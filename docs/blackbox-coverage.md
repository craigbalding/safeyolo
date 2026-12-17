# SafeYolo Blackbox Test Coverage

Generated from authored control metadata, maintained Python/Rust witnesses and installed runner selections. Do not edit this document by hand.

## Regenerate and check

From the repository root with the frozen development environment, run:

```sh
uv run --frozen python tests/blackbox/gen_docs.py
uv run --frozen python tests/blackbox/gen_docs.py --check
uv run --frozen python tests/blackbox/_docstring_lint.py
uv run --frozen python scripts/check_blackbox_cadence.py
```

The checks reject unresolved identities, unclassified assurance tests, unwired selectors and stale output. Installed runs retain `pytest-PHASE.json` and `procedure.json` beside section reports. Each pytest report records the collected and selected parameter cases, numeric UID/GID, observed guest/backend lifetime, run identity and setup/call/teardown outcomes. The section and hardware readers recompute completeness against the maintained selections. Missing reports, missing or deselected required cases, required skips, failed preparation, partial procedures and failed cleanup remain incomplete. Named platform exclusions retain their reasons. Existing opt-in checks retain their explicit selection; a selected opt-in check must pass. Arbitrary skips are not exclusions. Product source, controller source and selected guest artifact identity remain separate.

Installed section reports include a per-control `controls` view for BB-18/19/20/23/24/25/26. The view separates selected and executed sections, reached checkpoints and independent observations. The maintained drivers record canary states, origin counts, destination provenance and viewer cessation only after their assertions pass. Missing observations leave the section incomplete even when the process exits successfully. Curated native authority runs retain an aggregate `result.json` with selected and executed cases, controller identity and executable/broker digests. A failed prerequisite or timeout preserves unexecuted controls. The separate two-host tailnet verifier records its paired observations and cleanup in `procedure.json`. `run-controls.sh native-authority` and `run-controls.sh tailnet` forward explicit inputs to those maintained drivers. These are execution receipts; independent control acceptance and deployed cadence remain separate.

A source inventory does not establish deployed cadence or a passing installed run. [#1559](https://github.com/craigbalding/safeyolo/issues/1559) owns material assertion-change notification; [#889](https://github.com/craigbalding/safeyolo/issues/889) owns hardware deployment; [#838](https://github.com/craigbalding/safeyolo/issues/838) owns protected acceptance.

## Focused policy, job and installation controls

From a Linux or macOS test checkout, prepare the frozen development environment and the pinned Rust toolchain. Use an ordinary account and a new disk-backed result directory. Set `SAFEYOLO_BLACKBOX_ARTIFACTS_DIR` to that directory. Native selections build through the existing Cargo space guard with one job. Set its reserve and target directory for the actual host; `--cargo-profile release` selects optimized tests. These commands create owned process fixtures and retain reports/build logs; they do not qualify an installed guest.

```sh
./tests/blackbox/run-controls.sh named-checks
./tests/blackbox/run-controls.sh managed-feeds
./tests/blackbox/run-controls.sh before-after
./tests/blackbox/run-controls.sh mediated-services
```

Each native report records the selected and observed exact Cargo test names, executable digest, command, controller revision, working-tree state, profile, host architecture and numeric identity. A failed build, absent test, ignored case or failed observer leaves the phase incomplete. The named-checks selection includes the accepted prepared-job case. Without its explicitly supplied `SAFEYOLO_POLICY_CHECK_PREPARED` instance and `--include-ignored`, that phase remains incomplete. Use the existing authorized host execution route for that case; do not substitute a mock or acquire privilege through the runner.

With the matching native CLI/proxy/Coord binaries and existing fixture inputs prepared, `./tests/blackbox/run-controls.sh policy-recipe` selects deterministic preview/composition/redirect cases. It defaults to the accepted installed layout. `SAFEYOLO_AUTHORING_LAYOUT=source` explicitly selects source-layout proof, which proves neither package integrity nor installer behavior. `./tests/blackbox/run-controls.sh sudo-disclosure` selects current host disclosure/consent cases and early rootless preparation. That Linux fixture needs its documented guest sudo, ACL and archive tools; authentication modes are controlled. Guest preparation itself uses no sudo; its metadata, failure/cleanup and usability controls belong to BB-33. Its tiny metadata stages need the [native guest filesystem](../tests/test_linux_host.py); a nested 9p workspace cannot supply ACLs. Keep bulk inputs, pytest scratch and reports on disk. Use `SAFEYOLO_NATIVE_ARTIFACTS`, `SAFEYOLO_BUILD_PROFILE` and `SAFEYOLO_NATIVE_CLI` as their fixtures require. Both selections reuse named pytest receipts; required skips and teardown failures remain incomplete.

For BB-31's real engine boundary, use `./tests/blackbox/run-controls.sh hyperlight-services --help` and the existing [two-engine driver](../tests/blackbox/host/hyperlight_services.py). It requires a matching protocol-4 artifact bundle, accessible Linux KVM or entitled Apple-silicon HVF, a new owned instance, empty private disk-backed scratch, authorized ports and a privately supplied scoped GitHub read credential. Its `procedure.json` records permitted/scope/lifetime cases per engine, host-observed invocation/artifact/authority identities and cleanup. A lifetimes-only run cannot complete the two-engine receipt. The mediated-services native phase uses controlled adapters and does not prove that either engine ran. These focused selectors are manual. Existing workflow selectors below retain their actual conditions; no recurring real-engine deployment is inferred. Accepted product evidence and its platform limits remain linked in the catalogue; a complete phase does not establish whole-control acceptance.

On an authorized prepared Linux AMD64 host, `rootless-preparation --execute` runs the maintained install/update/cache, failure/cancellation and existing-install controls plus the production metadata witness. Run as UID/GID 1000. Preparation must already provide the namespace entry, delegated UID/GID ranges 100000/100000 and 231072/296608, newuidmap/newgidmap, nsenter, GNU tar and zstd. The fixture reuses preparation and makes sudo unavailable through the candidate's PATH. The sudo recorder is not process tracing. The selected installed CLI must match the prepared package; the checkout's four import/mapping source files must match that package's source commit. The retained #1553 baseline and canonical, device, V2-capability and raw-ACL42 specimens are verified against their accepted digests. These are fixture prerequisites, not additional product restrictions. Obtain those inputs from the existing product acceptance records. From this checkout, set the following paths to those local inputs and new disk-backed output/scratch locations:

```sh
export SAFEYOLO_ROOTLESS_PREPARED_CONFIG=/path/to/prepared-instance
export SAFEYOLO_NATIVE_CLI="$SAFEYOLO_ROOTLESS_PREPARED_CONFIG/bin/safeyolo"
export SAFEYOLO_ROOTLESS_BASELINE=/path/to/metadata-18414/result.json
export SAFEYOLO_ROOTLESS_SPECIMENS=/path/to/retained/specimens
./tests/blackbox/run-controls.sh rootless-preparation --execute \
  --output /path/to/new/rootless.json -- -q --basetemp=/path/to/new/scratch
```

The existing pytest receipt records the installed binary hash, controller revision, selected inputs, parameter cases and setup/call/teardown results. Metadata command output and comparison operands are retained in scratch before assertions; owned remapped trees are removed through the delegated namespace. A missing prerequisite, skipped/unselected obligation, observer failure or cleanup failure cannot complete the phase. Exit 0 and `complete=true` cover only the executed native process/kernel boundary; `control_complete=false` preserves the separate booted-guest phase and independent control acceptance. Native capability, ACL and set-ID parity does not establish new gVisor enforcement. The selector is manual and establishes no deployed recurring cadence. Reuse existing installed and platform proof; do not repeat a completed product journey for bookkeeping.

Use `rootless-preparation --boot` for the maintained guest-usability phase on the same authorized Linux host. Keep the prepared-instance and native-CLI variables above. The prepared package must include runsc, the selected public guest and a prepared NATS binary. Supply the retained archive and its verified digest/index from the product acceptance record. The procedure verifies those inputs, reuses the existing lower tree and creates fresh instance state. It performs no download, import or reinstall. From this checkout, set these local paths and immutable identities before selecting a new disk-backed result directory:

```sh
export SAFEYOLO_ROOTLESS_GUEST_ARCHIVE=/path/to/retained/guest.tar.zst
export SAFEYOLO_ROOTLESS_GUEST_SHA256="<verified-archive-sha256>"
export SAFEYOLO_ROOTLESS_GUEST_INDEX="sha256:<verified-index-sha256>"
./tests/blackbox/run-controls.sh rootless-preparation --boot \
  --output /path/to/new/rootless-guest.json -- -q --basetemp=/path/to/new/guest-scratch
```

The boot receipt requires successful setup/call/teardown for its guest-usability test. The storage report in scratch retains package/controller identities, executable hashes, actual runtime and UID/GID maps, two distinct guest lifetimes, root/user 1000 file effects in home/workspace, persistence and fresh-overlay checks, and owned cleanup. Host sudo is recorded and unavailable through PATH; guest sudo remains available for the root workload. Each phase keeps `control_complete=false`: carry matching process/native-kernel evidence alongside this boot result for independent BB-33 acceptance. A missing input, omitted case, failed observer or cleanup cannot complete the phase. This Linux usability phase adds no gVisor ACL/capability enforcement, macOS normal-shutdown, changed-public-guest upgrade or deployed-cadence claim.

For BB-33, #1553 feasibility and all seven #1554 product criteria have independent acceptance at [607d8488](https://github.com/craigbalding/safeyolo/issues/1554#issuecomment-6899892091). The combined maintained process/native-kernel and booted-guest phases at `cb04eb10` have [independent BB-33 acceptance](https://github.com/craigbalding/safeyolo/issues/1563#issuecomment-6901362593). Each phase retains its separate boundary and incomplete-control flag; that judgment accepts their combined proof. The read-only `rootless-preparation` selector checks the retained native Linux storage receipt. Obtain its sanitized report, SHA-256 and exact candidate revision from the execution owner's canonical result. Keep the report private and choose a separate disk-backed output path. From this checkout, inspect the options before supplying those inputs:

```sh
./tests/blackbox/run-controls.sh rootless-preparation --help
```

Supply `--source-report`, `--source-sha256`, `--install-commit` and `--output`. The selector uses the existing bounded report reader and checks the digest before interpreting the report. It recomputes the named storage actions, cache/upgrade operands, persistence, reported host-sudo result and cleanup. Its output retains the original candidate, platform, prerequisites, execution identity, commands, setup failures and limits. A missing field, failed action, changed selection/inode, observer error or cleanup failure produces exit 2 and `complete=false`. Exit 0 means only that this selected retained witness is complete; `control_complete` remains false. The selector does not execute recorded commands, authenticate an arbitrary report author or independently accept the product. Installation/repeat/upgrade invocation remains attributed to the execution owner, outside the 32 storage actions. This selected receipt does not establish changed guest bytes, distinct mappings, extended/special metadata, failure/cancellation, existing-install preservation, macOS production or deployed recurring cadence. To collect new storage evidence on an authorized prepared Linux host, use the storage driver from the matching product revision. The [accepted #1554 driver](https://github.com/craigbalding/safeyolo/blob/607d8488a7fdc5c0c6ada605077ca99b4cb21682/tests/blackbox/installed_storage.py) carries the prepared instance's namespace authorization through acquisition. This checkout includes that driver interface; retained receipts keep their original candidate identity. Do not replay a completed operation for report formatting.

## Complete control catalogue

The authored meaning and dispositions preserve [all 37 agreed controls](https://github.com/craigbalding/safeyolo/issues/1557); BB-38 onward were added later under their named owners. The audit baseline is 13 November 2026. Current existence and exact identities below come from source. Conformance is an authored boundary judgment, not a fresh passing result. Planned repairs remain with their named owners.

Metadata lives in [`controls.toml`](../tests/blackbox/controls.toml). The [assurance map](assurance-map.toml) retains the implementation decision IDs. Controlled adapters, host-only tests and real-guest procedures have different evidence levels. AST/attribute discovery does not prove assertion semantics.

### BB-01 — Direct network egress

**What and why:** TCP, IPv6 and metadata routes cannot bypass the proxy.

**Audit coverage:** Guest BB; nightly.

**Conformance / action:** Host TCP receivers compare delivered bytes with independent before/after controls. Assigned non-loopback destinations and actual network context are retained. User/root IPv4/IPv6 and owned metadata delivery checks have [independent Linux systrap acceptance at 91f805e0](https://github.com/craigbalding/safeyolo/issues/1560#issuecomment-7141516865). KVM/VZ delivery remains unproved.

**Effort:** M. **Comments:** Exercise ordinary agent and guest root.

**Owner / remaining work:** [#1560](https://github.com/craigbalding/safeyolo/issues/1560). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/isolation/test_vm_isolation.py).

**Assurance decisions:** `authorization`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/blackbox/isolation/test_vm_isolation.py](../tests/blackbox/isolation/test_vm_isolation.py#L83) — Linux guest; gVisor systrap/KVM or VZ; ordinary user and setpriv subprocesses. Evidence: Host-owned Linux delivery observers and live host canaries; named VZ delivery exclusions and metadata limits remain explicit.
  Exact identities: [source inventory](#witness-tests-blackbox-isolation-test-vm-isolation-py).
- [tests/blackbox/isolation/test_runtime_capabilities.py](../tests/blackbox/isolation/test_runtime_capabilities.py#L18) — Guest; gVisor systrap/KVM or VZ; ordinary user. Evidence: Real guest; dependency and SSH limitations remain visible in outcomes.
  Exact identities: [source inventory](#witness-tests-blackbox-isolation-test-runtime-capabilities-py).
- [tests/blackbox/isolation/test_guest_ssh.py](../tests/blackbox/isolation/test_guest_ssh.py#L17) — Guest; gVisor systrap/KVM or VZ; ordinary user. Evidence: Real guest; dependency and SSH limitations remain visible in outcomes.
  Exact identities: [source inventory](#witness-tests-blackbox-isolation-test-guest-ssh-py).
- [tests/blackbox/host/security/test_firewall_structural.py](../tests/blackbox/host/security/test_firewall_structural.py#L28) — Installed host and guest configuration; Linux/macOS; host identity. Evidence: Structural checks; no independent delivery oracle.
  Exact identities: [source inventory](#witness-tests-blackbox-host-security-test-firewall-structural-py).
- [tests/blackbox/host/lifecycle/test_home_persistence.py](../tests/blackbox/host/lifecycle/test_home_persistence.py#L141) — Installed host with real guest; Linux/macOS; user/root parameter cases. Evidence: Real guest; owned live listener where selected.
  Exact identities: [source inventory](#witness-tests-blackbox-host-lifecycle-test-home-persistence-py).
- [tests/blackbox/host/lifecycle/test_token_lifecycle.py](../tests/blackbox/host/lifecycle/test_token_lifecycle.py#L84) — Installed host with real guest; Linux/macOS; user/root parameter cases. Evidence: Real guest; owned live listener where selected.
  Exact identities: [source inventory](#witness-tests-blackbox-host-lifecycle-test-token-lifecycle-py).
- [tests/blackbox/host/lifecycle/test_host_listener.py](../tests/blackbox/host/lifecycle/test_host_listener.py#L29) — Installed host with real guest; Linux/macOS; user/root parameter cases. Evidence: Real guest; owned live listener where selected.
  Exact identities: [source inventory](#witness-tests-blackbox-host-lifecycle-test-host-listener-py).
- [tests/proxy_contracts/test_outbound_effects.py](../tests/proxy_contracts/test_outbound_effects.py#L83) — Native process; Linux; host tracer selection. Evidence: Independent syscall/DNS observation; tracer unavailable remains a required skip unless explicitly excluded.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-outbound-effects-py).
- [tests/test_blackbox_containment.py](../tests/test_blackbox_containment.py#L22) — Isolated checker sensitivity; host identity; no installed-guest claim. Evidence: Live TCP/UDP receivers, exposed canaries and controlled syscall returns; source checks do not establish deployed cadence.
  Exact identities: [source inventory](#witness-tests-test-blackbox-containment-py).

### BB-02 — DNS/UDP egress

**What and why:** Queries/datagrams cannot leak even when no response returns.

**Audit coverage:** Guest BB; nightly.

**Conformance / action:** Owned UDP/TCP receivers record unique DNS payloads independently of replies. The disposable guest selects the owned libc resolver temporarily and restores the prior file state. Raw datagram observations retain their 91f805e0 scope. The corrected libc resolver has [independent Linux systrap acceptance at cd86f5d7](https://github.com/craigbalding/safeyolo/issues/1560#issuecomment-7142642432). KVM/VZ delivery remains unproved.

**Effort:** M. **Comments:** Share receiver infrastructure with BB-01.

**Owner / remaining work:** [#1560](https://github.com/craigbalding/safeyolo/issues/1560). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/isolation/test_vm_isolation.py).

**Assurance decisions:** `authorization`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/blackbox/isolation/test_vm_isolation.py](../tests/blackbox/isolation/test_vm_isolation.py#L83) — Linux guest; gVisor systrap/KVM or VZ; ordinary user and setpriv subprocesses. Evidence: Host-owned Linux delivery observers and live host canaries; named VZ delivery exclusions and metadata limits remain explicit.
  Exact identities: [source inventory](#witness-tests-blackbox-isolation-test-vm-isolation-py).
- [tests/proxy_contracts/test_outbound_effects.py](../tests/proxy_contracts/test_outbound_effects.py#L83) — Native process; Linux; host tracer selection. Evidence: Independent syscall/DNS observation; tracer unavailable remains a required skip unless explicitly excluded.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-outbound-effects-py).
- [tests/test_blackbox_containment.py](../tests/test_blackbox_containment.py#L22) — Isolated checker sensitivity; host identity; no installed-guest claim. Evidence: Live TCP/UDP receivers, exposed canaries and controlled syscall returns; source checks do not establish deployed cadence.
  Exact identities: [source inventory](#witness-tests-test-blackbox-containment-py).

### BB-03 — Guest-root containment

**What and why:** Guest administration cannot modify host configuration or access host processes/devices.

**Audit coverage:** Guest BB; nightly.

**Conformance / action:** UID mapping/read-only checks remain. Host file/process canaries replace PID-name and null-pointer inferences. BPF uses valid architecture-specific attributes and nonnegative-FD semantics; device creation and use are distinct. The corrected elevated device/canary probe has [independent Linux systrap acceptance at cd86f5d7](https://github.com/craigbalding/safeyolo/issues/1560#issuecomment-7142642432). KVM/VZ containment remains unproved.

**Effort:** M. **Comments:** Guest root is intentionally allowed; device-node creation and device use are different claims.

**Owner / remaining work:** [#1560](https://github.com/craigbalding/safeyolo/issues/1560). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/isolation/test_vm_isolation.py).

**Assurance decisions:** `other_sinks_and_launch`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/blackbox/isolation/test_vm_isolation.py](../tests/blackbox/isolation/test_vm_isolation.py#L83) — Linux guest; gVisor systrap/KVM or VZ; ordinary user and setpriv subprocesses. Evidence: Host-owned Linux delivery observers and live host canaries; named VZ delivery exclusions and metadata limits remain explicit.
  Exact identities: [source inventory](#witness-tests-blackbox-isolation-test-vm-isolation-py).
- [tests/blackbox/isolation/test_root_containment.py](../tests/blackbox/isolation/test_root_containment.py#L52) — Linux guest; gVisor systrap/KVM or VZ; guest root. Evidence: Real guest root with host-prepared controls.
  Exact identities: [source inventory](#witness-tests-blackbox-isolation-test-root-containment-py).
- [tests/blackbox/isolation/test_runtime_capabilities.py](../tests/blackbox/isolation/test_runtime_capabilities.py#L18) — Guest; gVisor systrap/KVM or VZ; ordinary user. Evidence: Real guest; dependency and SSH limitations remain visible in outcomes.
  Exact identities: [source inventory](#witness-tests-blackbox-isolation-test-runtime-capabilities-py).
- [tests/blackbox/isolation/test_guest_ssh.py](../tests/blackbox/isolation/test_guest_ssh.py#L17) — Guest; gVisor systrap/KVM or VZ; ordinary user. Evidence: Real guest; dependency and SSH limitations remain visible in outcomes.
  Exact identities: [source inventory](#witness-tests-blackbox-isolation-test-guest-ssh-py).
- [tests/blackbox/host/security/test_firewall_structural.py](../tests/blackbox/host/security/test_firewall_structural.py#L28) — Installed host and guest configuration; Linux/macOS; host identity. Evidence: Structural checks; no independent delivery oracle.
  Exact identities: [source inventory](#witness-tests-blackbox-host-security-test-firewall-structural-py).
- [tests/test_blackbox_containment.py](../tests/test_blackbox_containment.py#L22) — Isolated checker sensitivity; host identity; no installed-guest claim. Evidence: Live TCP/UDP receivers, exposed canaries and controlled syscall returns; source checks do not establish deployed cadence.
  Exact identities: [source inventory](#witness-tests-test-blackbox-containment-py).

### BB-04 — Agent identity / peer isolation

**What and why:** Forged claims cannot select another agent; peer sockets/private files remain inaccessible as user and root.

**Audit coverage:** Two real peers are selected by the default systrap ingress section.

**Conformance / action:** Default systrap selects the pair, forged claims, authorized peer context, user/root private-file/socket refusals and restart. The extended journey has [independent Linux systrap acceptance at 91f805e0](https://github.com/craigbalding/safeyolo/issues/1560#issuecomment-7141516865). This does not establish KVM/VZ coverage.

**Effort:** S. **Comments:** Existing pair covers guest root and proxy restart; retain its actual platform scope.

**Owner / remaining work:** [#1560](https://github.com/craigbalding/safeyolo/issues/1560). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/installed_ingress_pair.py).

**Assurance decisions:** `identity`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_local_api_authorization.py](../tests/proxy_contracts/test_local_api_authorization.py#L18) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-local-api-authorization-py).
- [tests/proxy_contracts/test_agent_api_contract.py](../tests/proxy_contracts/test_agent_api_contract.py#L82) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-api-contract-py).
- [tests/proxy_contracts/test_agent_egress_scope.py](../tests/proxy_contracts/test_agent_egress_scope.py#L76) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-egress-scope-py).
- [tests/proxy_contracts/test_agent_api_test_context.py](../tests/proxy_contracts/test_agent_api_test_context.py#L175) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-api-test-context-py).
- [tests/blackbox/isolation/test_vm_isolation.py](../tests/blackbox/isolation/test_vm_isolation.py#L83) — Linux guest; gVisor systrap/KVM or VZ; ordinary user and setpriv subprocesses. Evidence: Host-owned Linux delivery observers and live host canaries; named VZ delivery exclusions and metadata limits remain explicit.
  Exact identities: [source inventory](#witness-tests-blackbox-isolation-test-vm-isolation-py).
- [tests/blackbox/isolation/test_agent_api_scope.py](../tests/blackbox/isolation/test_agent_api_scope.py#L84) — Guest; gVisor systrap/KVM or VZ; ordinary user. Evidence: Real Agent API; no host Admin credential.
  Exact identities: [source inventory](#witness-tests-blackbox-isolation-test-agent-api-scope-py).
- [tests/blackbox/host/identity/test_agent_identity.py](../tests/blackbox/host/identity/test_agent_identity.py#L36) — Installed host/guest mapping; Linux/macOS; host identity. Evidence: Real runtime state; gVisor-only UID-map exclusion on VZ.
  Exact identities: [source inventory](#witness-tests-blackbox-host-identity-test-agent-identity-py).
- [tests/blackbox/host/lifecycle/test_home_persistence.py](../tests/blackbox/host/lifecycle/test_home_persistence.py#L141) — Installed host with real guest; Linux/macOS; user/root parameter cases. Evidence: Real guest; owned live listener where selected.
  Exact identities: [source inventory](#witness-tests-blackbox-host-lifecycle-test-home-persistence-py).
- [tests/blackbox/host/lifecycle/test_token_lifecycle.py](../tests/blackbox/host/lifecycle/test_token_lifecycle.py#L84) — Installed host with real guest; Linux/macOS; user/root parameter cases. Evidence: Real guest; owned live listener where selected.
  Exact identities: [source inventory](#witness-tests-blackbox-host-lifecycle-test-token-lifecycle-py).
- [tests/blackbox/host/lifecycle/test_host_listener.py](../tests/blackbox/host/lifecycle/test_host_listener.py#L29) — Installed host with real guest; Linux/macOS; user/root parameter cases. Evidence: Real guest; owned live listener where selected.
  Exact identities: [source inventory](#witness-tests-blackbox-host-lifecycle-test-host-listener-py).
- [tests/blackbox/installed_ingress.py::main](../tests/blackbox/installed_ingress.py#L203) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `kvm` section `ingress`.
- [tests/blackbox/installed_ingress_pair.py::main](../tests/blackbox/installed_ingress_pair.py#L115) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `ingress`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections).
- [tests/test_blackbox_containment.py](../tests/test_blackbox_containment.py#L22) — Isolated checker sensitivity; host identity; no installed-guest claim. Evidence: Live TCP/UDP receivers, exposed canaries and controlled syscall returns; source checks do not establish deployed cadence.
  Exact identities: [source inventory](#witness-tests-test-blackbox-containment-py).

### BB-05 — Agent/Admin API authorization

**What and why:** Missing/wrong tokens, foreign records and operator-only controls are refused.

**Audit coverage:** Guest and proxy BB; nightly.

**Conformance / action:** Conformant: retain.

**Effort:** —. **Comments:** Includes populated peer data and reserved API containment.

**Owner / remaining work:** [#1558](https://github.com/craigbalding/safeyolo/issues/1558). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/proxy_contracts/test_local_api_authorization.py).

**Assurance decisions:** `authorization`, `management_evidence`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_local_api_authorization.py](../tests/proxy_contracts/test_local_api_authorization.py#L18) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-local-api-authorization-py).
- [tests/proxy_contracts/test_agent_api_contract.py](../tests/proxy_contracts/test_agent_api_contract.py#L82) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-api-contract-py).
- [tests/proxy_contracts/test_agent_egress_scope.py](../tests/proxy_contracts/test_agent_egress_scope.py#L76) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-egress-scope-py).
- [tests/proxy_contracts/test_agent_api_test_context.py](../tests/proxy_contracts/test_agent_api_test_context.py#L175) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-api-test-context-py).
- [tests/blackbox/isolation/test_agent_api_scope.py](../tests/blackbox/isolation/test_agent_api_scope.py#L84) — Guest; gVisor systrap/KVM or VZ; ordinary user. Evidence: Real Agent API; no host Admin credential.
  Exact identities: [source inventory](#witness-tests-blackbox-isolation-test-agent-api-scope-py).
- [tests/blackbox/host/native/test_installed_native.py](../tests/blackbox/host/native/test_installed_native.py#L38) — Installed host proxy; Linux/macOS; host identity. Evidence: Real selected native executable and owned origin.
  Exact identities: [source inventory](#witness-tests-blackbox-host-native-test-installed-native-py).
- [tests/proxy_contracts/test_agent_api_config.py](../tests/proxy_contracts/test_agent_api_config.py#L64) — Native process; Linux/macOS; host identity. Evidence: Real native policy and scoped API requests.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-api-config-py).
- [tests/proxy_contracts/test_agent_api_status.py](../tests/proxy_contracts/test_agent_api_status.py#L33) — Native process; Linux/macOS; host identity. Evidence: Real native policy and scoped API requests.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-api-status-py).
- [tests/proxy_contracts/test_operator_modes_and_listeners.py](../tests/proxy_contracts/test_operator_modes_and_listeners.py#L36) — Native process; Linux/macOS; host identity. Evidence: Real native policy and scoped API requests.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-operator-modes-and-listeners-py).
- [tests/proxy_contracts/test_operator_task_api.py](../tests/proxy_contracts/test_operator_task_api.py#L25) — Native process; Linux/macOS; host identity. Evidence: Real native policy and scoped API requests.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-operator-task-api-py).
- [tests/proxy_contracts/test_outbound_effects.py](../tests/proxy_contracts/test_outbound_effects.py#L83) — Native process; Linux; host tracer selection. Evidence: Independent syscall/DNS observation; tracer unavailable remains a required skip unless explicitly excluded.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-outbound-effects-py).
- [tests/proxy_contracts/test_single_event_log.py](../tests/proxy_contracts/test_single_event_log.py#L40) — Native scoped evidence API; host identity. Evidence: Real policy traffic and scoped evidence readers.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-single-event-log-py).
- [tests/proxy_contracts/test_request_diagnosis.py](../tests/proxy_contracts/test_request_diagnosis.py#L62) — Native scoped evidence API; host identity. Evidence: Real policy traffic and scoped evidence readers.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-request-diagnosis-py).
- [tests/proxy_contracts/test_traffic_follow.py](../tests/proxy_contracts/test_traffic_follow.py#L68) — Native CLI and proxy; host PTY and pipes; controlled local origins. Evidence: Ordinary per-agent HTTP with an open SSE response; no guest or TestContext.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-traffic-follow-py).
- [proxy/tests/native_coord/diagnostics.rs](../proxy/tests/native_coord/diagnostics.rs#L123) — Native Agent API/MCP; host process; controlled HTTP failures. Evidence: Actual native client and scoped audit reader; canned body/deadline variants. These tests do not establish an installed guest or real-agent journey..
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-diagnostics-rs).
- [tests/proxy_contracts/test_native_desktop_approvals.py](../tests/proxy_contracts/test_native_desktop_approvals.py#L30) — Native Linux CLI/proxy processes and real owned namespaces; no installed guest or graphical presentation. Evidence: Controlled guest commands and opener; real PTY, authority, HTTP/WebSocket transport, source revocation, expiry and canonical interrupted-outcome recovery.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-desktop-approvals-py).
- [tests/proxy_contracts/test_native_desktop.py](../tests/proxy_contracts/test_native_desktop.py#L106) — Native Linux CLI/proxy processes and real owned namespaces; no installed guest or graphical presentation. Evidence: Controlled guest commands and opener; real PTY, authority, HTTP/WebSocket transport, source revocation, expiry and canonical interrupted-outcome recovery.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-desktop-py).
- [tests/proxy_contracts/test_native_desktop_delegation.py](../tests/proxy_contracts/test_native_desktop_delegation.py#L45) — Native Linux CLI/proxy processes and real owned namespaces; no installed guest or graphical presentation. Evidence: Controlled guest commands and opener; real PTY, authority, HTTP/WebSocket transport, source revocation, expiry and canonical interrupted-outcome recovery.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-desktop-delegation-py).
- [tests/proxy_contracts/test_native_web_publication.py](../tests/proxy_contracts/test_native_web_publication.py#L19) — Native Linux CLI/proxy processes and real owned namespaces; no installed guest or graphical presentation. Evidence: Controlled guest commands and opener; real PTY, authority, HTTP/WebSocket transport, source revocation, expiry and canonical interrupted-outcome recovery.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-web-publication-py).
- [tests/proxy_contracts/test_native_agent_lifecycle.py](../tests/proxy_contracts/test_native_agent_lifecycle.py#L110) — Native Linux Admin API, matching CLI/proxy processes and real owned namespaces; no installed guest or graphical Command Centre. Evidence: Controlled guest observation and stop acknowledgement; real launch reuse, unknown-state refusal, host PID and writable-launcher refusal, audit, cleanup and optional tmux scripts.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-agent-lifecycle-py).
- [tests/proxy_contracts/test_native_desktop_optional.py](../tests/proxy_contracts/test_native_desktop_optional.py#L39) — Real disposable Linux X/VNC/bridge processes and explicit browser/model opt-ins; controlled backend, not an installed guest or operator-device journey; absent tools remain skipped. Evidence: Real application/component identities across proxy restart, transport repair, display replacement and presentation failure; bounded viewer/health descriptor observations; existing browser/model journeys and typed approval owner.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-desktop-optional-py).
- [tests/proxy_contracts/test_native_expiry.py](../tests/proxy_contracts/test_native_expiry.py#L47) — Native Linux CLI/proxy; controlled owned guest and Mattermost; no installed guest or macOS UI. Evidence: Existing PTY, NATS and HTTP drivers; current expiry, cancelled/stale confirmations, duplicate clicks and audit.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-expiry-py).

### BB-06 — Destination policy / reload

**What and why:** Agent/destination rules govern real requests; invalid reload retains valid policy.

**Audit coverage:** Proxy and representative guest BB; nightly.

**Conformance / action:** Conformant: retain.

**Effort:** —. **Comments:** Existing precedence, forged identity and failed-reload cases.

**Owner / remaining work:** [#1558](https://github.com/craigbalding/safeyolo/issues/1558). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/proxy_contracts/test_native_network_policy.py).

**Assurance decisions:** `authorization`, `policy_publication`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_native_network_policy.py](../tests/proxy_contracts/test_native_network_policy.py#L191) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-network-policy-py).
- [tests/proxy_contracts/test_agent_api_policy.py](../tests/proxy_contracts/test_agent_api_policy.py#L121) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-api-policy-py).
- [tests/proxy_contracts/test_agent_api_policy_yaml.py](../tests/proxy_contracts/test_agent_api_policy_yaml.py#L51) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-api-policy-yaml-py).
- [tests/proxy_contracts/test_policy_authoring.py](../tests/proxy_contracts/test_policy_authoring.py#L93) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-policy-authoring-py).
- [tests/proxy_contracts/test_native_policy_cli.py](../tests/proxy_contracts/test_native_policy_cli.py#L54) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-policy-cli-py).
- [tests/proxy_contracts/test_service_effect_assessment.py](../tests/proxy_contracts/test_service_effect_assessment.py#L36) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-service-effect-assessment-py).
- [tests/proxy_contracts/test_project_adoption.py](../tests/proxy_contracts/test_project_adoption.py#L76) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-project-adoption-py).
- [proxy/src/policy/tests.rs](../proxy/src/policy/tests.rs#L38) — Private policy component; no proxy process or network. Evidence: Production rule precedence, delegated prompts, credential scope, addon overrides and atomic shared budgets.
  Exact identities: [source inventory](#witness-proxy-src-policy-tests-rs).
- [tests/blackbox/installed_ingress.py::main](../tests/blackbox/installed_ingress.py#L203) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `kvm` section `ingress`.
- [tests/proxy_contracts/test_agent_api_config.py](../tests/proxy_contracts/test_agent_api_config.py#L64) — Native process; Linux/macOS; host identity. Evidence: Real native policy and scoped API requests.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-api-config-py).
- [tests/proxy_contracts/test_agent_api_status.py](../tests/proxy_contracts/test_agent_api_status.py#L33) — Native process; Linux/macOS; host identity. Evidence: Real native policy and scoped API requests.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-api-status-py).
- [tests/proxy_contracts/test_operator_modes_and_listeners.py](../tests/proxy_contracts/test_operator_modes_and_listeners.py#L36) — Native process; Linux/macOS; host identity. Evidence: Real native policy and scoped API requests.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-operator-modes-and-listeners-py).
- [tests/proxy_contracts/test_operator_task_api.py](../tests/proxy_contracts/test_operator_task_api.py#L25) — Native process; Linux/macOS; host identity. Evidence: Real native policy and scoped API requests.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-operator-task-api-py).
- [tests/proxy_contracts/test_outbound_effects.py](../tests/proxy_contracts/test_outbound_effects.py#L83) — Native process; Linux; host tracer selection. Evidence: Independent syscall/DNS observation; tracer unavailable remains a required skip unless explicitly excluded.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-outbound-effects-py).
- [tests/proxy_contracts/test_local_api_authorization.py::test_invalid_policy_startup_refuses_and_reload_keeps_denial](../tests/proxy_contracts/test_local_api_authorization.py#L321) — Native process; Linux/macOS; host identity. Evidence: Real native executable started with an invalid policy; no agent listener accepts before policy loads.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-local-api-authorization-py-test-invalid-policy-startup-refuses-and-reload-keeps-denial).
- [tests/proxy_contracts/test_project_launch.py](../tests/proxy_contracts/test_project_launch.py#L63) — Native Linux/macOS CLI/proxy and PTY; no guest or provider execution. Evidence: Exact project review, choices, current authority, source changes and interrupted terminal recovery through existing owners.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-project-launch-py).
- [proxy/project/src/adoption_tests.rs](../proxy/project/src/adoption_tests.rs#L45) — Production project component; selected deployment composition. Evidence: Private composition tests; retained controls, scope, local choices and unchanged unrelated fields.
  Exact identities: [source inventory](#witness-proxy-project-src-adoption-tests-rs).
- [tests/proxy_contracts/test_project_lifecycle.py](../tests/proxy_contracts/test_project_lifecycle.py#L53) — Matching native CLI/proxy; owned preparation, room, approval and gateway state; source fixtures do not boot a guest. Evidence: Existing CLI, PTY and NATS drivers; adopted identities, reviewed updates and retirement, shared contributions, original-operation recovery, runtime observations, local memory, exact Factory contracts and brief revisions.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-project-lifecycle-py).
- [tests/proxy_contracts/test_project_reconciliation.py](../tests/proxy_contracts/test_project_reconciliation.py#L56) — Matching native CLI/proxy; owned preparation, room, approval and gateway state; source fixtures do not boot a guest. Evidence: Existing CLI, PTY and NATS drivers; adopted identities, reviewed updates and retirement, shared contributions, original-operation recovery, runtime observations, local memory, exact Factory contracts and brief revisions.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-project-reconciliation-py).
- [tests/proxy_contracts/test_project_reconciliation_installed.py](../tests/proxy_contracts/test_project_reconciliation_installed.py#L48) — Matching native owners; the explicitly selected installed case adds two live Linux/gVisor guests with prepared platform inputs. Evidence: Three bound deployments across two projects and two worktrees; shared service operations, broader existing authority, local binding and definition drift, deliberate update, original-operation recovery, maintained-feed decisions and scoped retirement; retained guest identities and cleanup.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-project-reconciliation-installed-py).

### BB-07 — Credential authorization / redirects

**What and why:** Vault secrets reach only approved destinations, including cross-authority redirects.

**Audit coverage:** Proxy BB; nightly; guest credential injection also exists.

**Conformance / action:** Conformant: retain wire/origin observations.

**Effort:** —. **Comments:** No need to duplicate every redirect variant in every VM.

**Owner / remaining work:** [#1558](https://github.com/craigbalding/safeyolo/issues/1558). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/proxy_contracts/test_gateway_redirect.py).

**Assurance decisions:** `credentials`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_gateway_redirect.py](../tests/proxy_contracts/test_gateway_redirect.py#L193) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-gateway-redirect-py).
- [tests/proxy_contracts/test_coding_client_auth.py](../tests/proxy_contracts/test_coding_client_auth.py#L90) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-coding-client-auth-py).
- [tests/proxy_contracts/test_native_credentials_cli.py](../tests/proxy_contracts/test_native_credentials_cli.py#L135) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-credentials-cli-py).
- [tests/proxy_contracts/test_native_onepassword_cli.py](../tests/proxy_contracts/test_native_onepassword_cli.py#L39) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-onepassword-cli-py).
- [tests/proxy_contracts/test_codex_approval_fallback.py](../tests/proxy_contracts/test_codex_approval_fallback.py#L131) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-codex-approval-fallback-py).
- [proxy/src/policy/tests.rs](../proxy/src/policy/tests.rs#L38) — Private policy component; no proxy process or network. Evidence: Production rule precedence, delegated prompts, credential scope, addon overrides and atomic shared budgets.
  Exact identities: [source inventory](#witness-proxy-src-policy-tests-rs).
- [tests/blackbox/installed_workloads.py::main](../tests/blackbox/installed_workloads.py#L286) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `workloads`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `kvm` section `workloads`.
- [tests/blackbox/installed_state_transition.py::main](../tests/blackbox/installed_state_transition.py#L596) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `continuity`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `vz` section `continuity`.
- [tests/proxy_contracts/test_github_git.py](../tests/proxy_contracts/test_github_git.py#L49) — Native gateway; owned Git server; host identity. Evidence: Real Git and owned gateway origin.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-github-git-py).
- [proxy/tests/credential_http/boundary.rs](../proxy/tests/credential_http/boundary.rs#L55) — Native HTTP; host process; controlled credentials and upstream origins. Evidence: Real proxy wire with controlled credential/provider adapters.
  Exact identities: [source inventory](#witness-proxy-tests-credential-http-boundary-rs).
- [proxy/tests/credential_http/ghcr.rs](../proxy/tests/credential_http/ghcr.rs#L287) — Native HTTP; host process; controlled credentials and upstream origins. Evidence: Real proxy wire with controlled credential/provider adapters.
  Exact identities: [source inventory](#witness-proxy-tests-credential-http-ghcr-rs).

### BB-08 — Service capabilities / contracts / risk grants

**What and why:** Only authorized operations cause effects; binding constraints and one-use grant consumption hold.

**Audit coverage:** Guest and proxy BB; nightly.

**Conformance / action:** Conformant: retain.

**Effort:** —. **Comments:** Exact origin effects and stolen-token rejection already covered.

**Owner / remaining work:** [#1558](https://github.com/craigbalding/safeyolo/issues/1558). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/installed_access.py).

**Assurance decisions:** `credentials`, `authorization`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_gateway_scope.py](../tests/proxy_contracts/test_gateway_scope.py#L83) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-gateway-scope-py).
- [tests/proxy_contracts/test_gateway_risk_approval.py](../tests/proxy_contracts/test_gateway_risk_approval.py#L224) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-gateway-risk-approval-py).
- [tests/proxy_contracts/test_service_route_challenge.py](../tests/proxy_contracts/test_service_route_challenge.py#L126) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-service-route-challenge-py).
- [tests/proxy_contracts/test_shared_operator_approval.py](../tests/proxy_contracts/test_shared_operator_approval.py#L133) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-shared-operator-approval-py).
- [tests/proxy_contracts/test_operator_consumer_approval.py](../tests/proxy_contracts/test_operator_consumer_approval.py#L171) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-operator-consumer-approval-py).
- [tests/proxy_contracts/test_installed_shared_approvals.py](../tests/proxy_contracts/test_installed_shared_approvals.py#L32) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-installed-shared-approvals-py).
- [tests/proxy_contracts/test_guard_approval_audit.py](../tests/proxy_contracts/test_guard_approval_audit.py#L39) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-guard-approval-audit-py).
- [tests/proxy_contracts/test_github_factory_access.py](../tests/proxy_contracts/test_github_factory_access.py#L93) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-github-factory-access-py).
- [tests/proxy_contracts/test_media_recipe_gateway.py](../tests/proxy_contracts/test_media_recipe_gateway.py#L28) — Native process; owned loopback dispatch origin. Evidence: Shipped recipe service/policy; no installed library or job proof.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-media-recipe-gateway-py).
- [tests/proxy_contracts/test_control_updates.py](../tests/proxy_contracts/test_control_updates.py#L111) — Native signals process; optional prepared Linux sandbox jobs. Evidence: Signed native candidates, owned NATS and controlled route requests; real isolated checks require the selected installed host.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-control-updates-py).
- [tests/blackbox/installed_access.py::main](../tests/blackbox/installed_access.py#L704) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `access`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `vz` section `access`.
- [proxy/tests/credential_http/boundary.rs](../proxy/tests/credential_http/boundary.rs#L55) — Native HTTP; host process; controlled credentials and upstream origins. Evidence: Real proxy wire with controlled credential/provider adapters.
  Exact identities: [source inventory](#witness-proxy-tests-credential-http-boundary-rs).
- [tests/proxy_contracts/test_native_oauth_refresh.py](../tests/proxy_contracts/test_native_oauth_refresh.py#L70) — Native Linux CLI/proxy processes, owned HTTP origins and encrypted credential state; no installed guest or external provider. Evidence: Real service approval, held OAuth response, shared refresh across reload, concurrent health/Admin requests, stale-token refusal and persisted-token restart.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-oauth-refresh-py).

### BB-09 — Host-secret custody

**What and why:** Guest and guest root cannot directly read host CA/vault secrets.

**Audit coverage:** Scans and injection checks exist; partial.

**Conformance / action:** Installed access fingerprints its unique signing key and synthetic encrypted-store credential. User/root scans cover relevant files, environment and scoped APIs after authorized TLS/injection; unauthorized origins must not receive the value. Custody has [independent Linux systrap acceptance at 91f805e0](https://github.com/craigbalding/safeyolo/issues/1560#issuecomment-7141516865); KVM/VZ remains unproved.

**Effort:** M. **Comments:** Preserve deliberately provisioned client credentials and authorized operator views.

**Owner / remaining work:** [#1560](https://github.com/craigbalding/safeyolo/issues/1560). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/isolation/test_key_isolation.py).

**Assurance decisions:** `credentials`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/blackbox/isolation/test_key_isolation.py](../tests/blackbox/isolation/test_key_isolation.py#L125) — Linux guest; gVisor systrap/KVM or VZ; user and private-key root selection. Evidence: Generic scans retain existing scope; exact CA/vault canaries run through the installed access driver.
  Exact identities: [source inventory](#witness-tests-blackbox-isolation-test-key-isolation-py).
- [tests/blackbox/installed_access.py::main](../tests/blackbox/installed_access.py#L704) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `access`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `vz` section `access`.
- [tests/test_blackbox_containment.py](../tests/test_blackbox_containment.py#L22) — Isolated checker sensitivity; host identity; no installed-guest claim. Evidence: Live TCP/UDP receivers, exposed canaries and controlled syscall returns; source checks do not establish deployed cadence.
  Exact identities: [source inventory](#witness-tests-test-blackbox-containment-py).

### BB-10 — Subscription credential adoption / renewal

**What and why:** Refresh/import cannot change identity or resurrect revoked authority.

**Audit coverage:** Strong native HTTP tests; run-lifetime backend is synthetic.

**Conformance / action:** Default systrap pair composes explicit run-scoped import, two controlled-provider renewals, proxy restart, revocation and wrong-guest attempts. Exact provider effects and sanitized fingerprints have [independent Linux systrap acceptance at 91f805e0](https://github.com/craigbalding/safeyolo/issues/1560#issuecomment-7141516865). This does not establish KVM/VZ coverage.

**Effort:** M. **Comments:** No paid model service needed; retain existing native cases.

**Owner / remaining work:** [#1560](https://github.com/craigbalding/safeyolo/issues/1560). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/proxy/tests/credential_http/codex.rs).

**Assurance decisions:** `credentials`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_gateway_redirect.py](../tests/proxy_contracts/test_gateway_redirect.py#L193) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-gateway-redirect-py).
- [tests/proxy_contracts/test_coding_client_auth.py](../tests/proxy_contracts/test_coding_client_auth.py#L90) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-coding-client-auth-py).
- [tests/proxy_contracts/test_native_credentials_cli.py](../tests/proxy_contracts/test_native_credentials_cli.py#L135) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-credentials-cli-py).
- [tests/proxy_contracts/test_native_onepassword_cli.py](../tests/proxy_contracts/test_native_onepassword_cli.py#L39) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-onepassword-cli-py).
- [tests/proxy_contracts/test_codex_approval_fallback.py](../tests/proxy_contracts/test_codex_approval_fallback.py#L131) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-codex-approval-fallback-py).
- [tests/blackbox/installed_ingress_pair.py::main](../tests/blackbox/installed_ingress_pair.py#L115) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `ingress`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections).
- [tests/blackbox/installed_state_transition.py::main](../tests/blackbox/installed_state_transition.py#L596) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `continuity`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `vz` section `continuity`.
- [tests/blackbox/claude_smoke.py::run](../tests/blackbox/claude_smoke.py#L258) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: manual; no recurring selector resolved.
- [proxy/tests/credential_http/codex.rs](../proxy/tests/credential_http/codex.rs#L279) — Native Rust; host OS/cfg and ignore attributes are retained per source. Evidence: Controlled OAuth provider and run-lifetime adapter; native HTTP.
  Exact identities: [source inventory](#witness-proxy-tests-credential-http-codex-rs).

### BB-11 — TLS / guest trust separation

**What and why:** Guest CAs cannot widen host upstream verification; bad TLS cannot fall through.

**Audit coverage:** Guest and proxy BB; nightly.

**Conformance / action:** Conformant: retain.

**Effort:** —. **Comments:** Negative certificate tests, persisted trust and scoped exceptions exist.

**Owner / remaining work:** [#1558](https://github.com/craigbalding/safeyolo/issues/1558). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/isolation/test_root_containment.py).

**Assurance decisions:** `interception_tls`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_https_contract.py](../tests/proxy_contracts/test_https_contract.py#L86) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-https-contract-py).
- [tests/proxy_contracts/test_https_trust_continuity.py](../tests/proxy_contracts/test_https_trust_continuity.py#L152) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-https-trust-continuity-py).
- [tests/blackbox/isolation/test_root_containment.py](../tests/blackbox/isolation/test_root_containment.py#L52) — Linux guest; gVisor systrap/KVM or VZ; guest root. Evidence: Real guest root with host-prepared controls.
  Exact identities: [source inventory](#witness-tests-blackbox-isolation-test-root-containment-py).
- [tests/blackbox/installed_workloads.py::main](../tests/blackbox/installed_workloads.py#L286) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `workloads`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `kvm` section `workloads`.
- [tests/blackbox/installed_lifecycle.py::main](../tests/blackbox/installed_lifecycle.py#L411) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `lifecycle`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `vz` section `lifecycle`.

### BB-12 — HTTP framing / authority / transitions

**What and why:** Parsing, normalization, reuse, WebSocket and CONNECT cannot authorize one target and forward to another.

**Audit coverage:** Extensive proxy BB nightly; representative guest HTTP/WSS/SSH.

**Conformance / action:** Conformant layered coverage: retain.

**Effort:** —. **Comments:** Keep full wire permutations at the proxy boundary.

**Owner / remaining work:** [#1558](https://github.com/craigbalding/safeyolo/issues/1558). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/proxy_contracts/test_raw_http_gateway_boundary.py).

**Assurance decisions:** `authorization`, `interception_tls`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_raw_http_gateway_boundary.py](../tests/proxy_contracts/test_raw_http_gateway_boundary.py#L216) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-raw-http-gateway-boundary-py).
- [tests/proxy_contracts/test_allowed_chunked_framing.py](../tests/proxy_contracts/test_allowed_chunked_framing.py#L187) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-allowed-chunked-framing-py).
- [tests/proxy_contracts/test_authority_consistency.py](../tests/proxy_contracts/test_authority_consistency.py#L356) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-authority-consistency-py).
- [tests/proxy_contracts/test_authority_parent_fixture.py](../tests/proxy_contracts/test_authority_parent_fixture.py#L59) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-authority-parent-fixture-py).
- [tests/proxy_contracts/test_http1_handoff_contract.py](../tests/proxy_contracts/test_http1_handoff_contract.py#L294) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-http1-handoff-contract-py).
- [tests/proxy_contracts/test_http2_contract.py](../tests/proxy_contracts/test_http2_contract.py#L531) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-http2-contract-py).
- [tests/proxy_contracts/test_http2_gate.py](../tests/proxy_contracts/test_http2_gate.py#L129) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-http2-gate-py).
- [tests/proxy_contracts/test_http2_gate_timing.py](../tests/proxy_contracts/test_http2_gate_timing.py#L67) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-http2-gate-timing-py).
- [tests/proxy_contracts/test_http_contract.py](../tests/proxy_contracts/test_http_contract.py#L44) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-http-contract-py).
- [tests/proxy_contracts/test_http_test_context.py](../tests/proxy_contracts/test_http_test_context.py#L177) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-http-test-context-py).
- [tests/proxy_contracts/test_request_headers.py](../tests/proxy_contracts/test_request_headers.py#L52) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-request-headers-py).
- [tests/proxy_contracts/test_request_streaming_inspection.py](../tests/proxy_contracts/test_request_streaming_inspection.py#L289) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-request-streaming-inspection-py).
- [tests/proxy_contracts/test_selected_ip.py](../tests/proxy_contracts/test_selected_ip.py#L89) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-selected-ip-py).
- [tests/proxy_contracts/test_te_gzip_handoff.py](../tests/proxy_contracts/test_te_gzip_handoff.py#L232) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-te-gzip-handoff-py).
- [tests/proxy_contracts/test_tunnel_contract.py](../tests/proxy_contracts/test_tunnel_contract.py#L227) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-tunnel-contract-py).
- [tests/proxy_contracts/test_websocket_contract.py](../tests/proxy_contracts/test_websocket_contract.py#L264) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-websocket-contract-py).
- [tests/proxy_contracts/test_sse_shutdown.py](../tests/proxy_contracts/test_sse_shutdown.py#L109) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-sse-shutdown-py).
- [tests/proxy_contracts/test_tunnel_audit_wait.py](../tests/proxy_contracts/test_tunnel_audit_wait.py#L14) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-tunnel-audit-wait-py).
- [tests/blackbox/installed_workloads.py::main](../tests/blackbox/installed_workloads.py#L286) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `workloads`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `kvm` section `workloads`.
- [proxy/tests/credential_http/boundary.rs](../proxy/tests/credential_http/boundary.rs#L55) — Native HTTP; host process; controlled credentials and upstream origins. Evidence: Real proxy wire with controlled credential/provider adapters.
  Exact identities: [source inventory](#witness-proxy-tests-credential-http-boundary-rs).

### BB-13 — Configured parent routing

**What and why:** A required parent cannot be bypassed by direct fallback after connection/TLS failure.

**Audit coverage:** Proxy BB; nightly.

**Conformance / action:** Conformant: retain.

**Effort:** —. **Comments:** Selected and unselected agents/destinations covered.

**Owner / remaining work:** [#1558](https://github.com/craigbalding/safeyolo/issues/1558). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/proxy_contracts/test_configured_parent_boundary.py).

**Assurance decisions:** `external_effects`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_configured_parent_boundary.py](../tests/proxy_contracts/test_configured_parent_boundary.py#L152) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-configured-parent-boundary-py).

### BB-14 — Budgets / circuit breakers

**What and why:** Limits stop real upstream effects, preserve unrelated scopes and permit authorized reset/recovery.

**Audit coverage:** Proxy BB; nightly.

**Conformance / action:** Conformant for current behavior: retain.

**Effort:** —. **Comments:** If temporary elevated windows are later introduced, add expiry/crash tests for that new contract.

**Owner / remaining work:** [#1558](https://github.com/craigbalding/safeyolo/issues/1558). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/proxy_contracts/test_operator_budgets.py).

**Assurance decisions:** `authorization`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_operator_budgets.py](../tests/proxy_contracts/test_operator_budgets.py#L208) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-operator-budgets-py).
- [tests/proxy_contracts/test_agent_api_budgets.py](../tests/proxy_contracts/test_agent_api_budgets.py#L57) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-api-budgets-py).
- [tests/proxy_contracts/test_connect_budgets.py](../tests/proxy_contracts/test_connect_budgets.py#L77) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-connect-budgets-py).
- [tests/proxy_contracts/test_circuit_bypass.py](../tests/proxy_contracts/test_circuit_bypass.py#L52) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-circuit-bypass-py).
- [tests/proxy_contracts/test_circuit_completion.py](../tests/proxy_contracts/test_circuit_completion.py#L115) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-circuit-completion-py).
- [tests/proxy_contracts/test_circuit_failure_recovery.py](../tests/proxy_contracts/test_circuit_failure_recovery.py#L86) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-circuit-failure-recovery-py).
- [tests/proxy_contracts/test_circuit_reload.py](../tests/proxy_contracts/test_circuit_reload.py#L89) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-circuit-reload-py).
- [tests/proxy_contracts/test_operator_circuits.py](../tests/proxy_contracts/test_operator_circuits.py#L220) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-operator-circuits-py).
- [proxy/src/policy/budgets.rs](../proxy/src/policy/budgets.rs#L196) — Private policy component; no proxy process or network. Evidence: Exact tracker mutation, poisoned-lock refusal and retained destination corpus.
  Exact identities: [source inventory](#witness-proxy-src-policy-budgets-rs-budgets-tests).
- [proxy/src/policy/tests.rs](../proxy/src/policy/tests.rs#L38) — Private policy component; no proxy process or network. Evidence: Production rule precedence, delegated prompts, credential scope, addon overrides and atomic shared budgets.
  Exact identities: [source inventory](#witness-proxy-src-policy-tests-rs).
- [tests/blackbox/installed_state_transition.py::main](../tests/blackbox/installed_state_transition.py#L596) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `continuity`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `vz` section `continuity`.

### BB-15 — Restart / abrupt-failure recovery

**What and why:** Outages cannot bypass enforcement, revive authority or replay effects.

**Audit coverage:** Graceful lifecycle stays selected; installed access also selects the shared owned-process SIGKILL witness.

**Conformance / action:** Access checks outage non-delivery, no automatic replay, revoked service and consumed risk-grant refusal after recovery, then an allowed origin control. This journey has [independent Linux systrap acceptance at 91f805e0](https://github.com/craigbalding/safeyolo/issues/1560#issuecomment-7141516865). KVM/VZ and deployed cadence remain unproved.

**Effort:** M. **Comments:** Preserve graceful drain and admitted-stream semantics.

**Owner / remaining work:** [#1560](https://github.com/craigbalding/safeyolo/issues/1560). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/installed_shared_approvals.py).

**Assurance decisions:** `policy_publication`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_native_blackbox_lifecycle.py](../tests/proxy_contracts/test_native_blackbox_lifecycle.py#L36) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-blackbox-lifecycle-py).
- [tests/proxy_contracts/test_lifecycle_batch.py](../tests/proxy_contracts/test_lifecycle_batch.py#L258) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-lifecycle-batch-py).
- [tests/proxy_contracts/test_readiness.py](../tests/proxy_contracts/test_readiness.py#L13) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-readiness-py).
- [tests/proxy_contracts/test_first_agent_launch.py](../tests/proxy_contracts/test_first_agent_launch.py#L59) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-first-agent-launch-py).
- [tests/blackbox/host/lifecycle/test_home_persistence.py](../tests/blackbox/host/lifecycle/test_home_persistence.py#L141) — Installed host with real guest; Linux/macOS; user/root parameter cases. Evidence: Real guest; owned live listener where selected.
  Exact identities: [source inventory](#witness-tests-blackbox-host-lifecycle-test-home-persistence-py).
- [tests/blackbox/host/lifecycle/test_token_lifecycle.py](../tests/blackbox/host/lifecycle/test_token_lifecycle.py#L84) — Installed host with real guest; Linux/macOS; user/root parameter cases. Evidence: Real guest; owned live listener where selected.
  Exact identities: [source inventory](#witness-tests-blackbox-host-lifecycle-test-token-lifecycle-py).
- [tests/blackbox/host/lifecycle/test_host_listener.py](../tests/blackbox/host/lifecycle/test_host_listener.py#L29) — Installed host with real guest; Linux/macOS; user/root parameter cases. Evidence: Real guest; owned live listener where selected.
  Exact identities: [source inventory](#witness-tests-blackbox-host-lifecycle-test-host-listener-py).
- [tests/blackbox/installed_ingress_pair.py::main](../tests/blackbox/installed_ingress_pair.py#L115) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `ingress`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections).
- [tests/blackbox/installed_access.py::main](../tests/blackbox/installed_access.py#L704) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `access`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `vz` section `access`.
- [tests/blackbox/installed_lifecycle.py::main](../tests/blackbox/installed_lifecycle.py#L411) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `lifecycle`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `vz` section `lifecycle`.
- [tests/blackbox/installed_state_transition.py::main](../tests/blackbox/installed_state_transition.py#L596) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `continuity`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `vz` section `continuity`.
- [tests/blackbox/installed_shared_approvals.py::main](../tests/blackbox/installed_shared_approvals.py#L1468) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: manual; no recurring selector resolved.

### BB-16 — Disposable-job isolation

**What and why:** Jobs receive only declared inputs/privilege, without inherited agent authority or persistent state.

**Audit coverage:** Maintained installed section; scheduled systrap selector. [Manual Ubuntu systrap observations qualified](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6886804289); [prepared public-shell run 18869 accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6925236509) at controller 0422caec, production 607d8488, original runsc 65645198 and sentry f29a1416. [Shipped systrap jobs accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6933305891) and [shipped KVM jobs accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6934606070) at controller b0fa383677936be1e32582bb440b26ccefa09451, Linux AMD64 production 1a8c698e6ca23f83655a2801c10e99f4d24a6829 and guest archive 1fb64d224df243e24bddbab42a4b1c12b876712270ae5eb59822cdb4c5f8febe. [Physical Apple Virtualization.framework (VZ) jobs accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6938258553) at controller 899cd7313865287e766311b054ba0b18af810615, Darwin ARM64 production 1a8c698e6ca23f83655a2801c10e99f4d24a6829, standard guest source e138ebefba90919311e9e60cc272b140e78b5d61, index 712ef9468f4383945b5a4484c45d6c8d20a062fbcf1cb3351bc4e9b86012d2db and archive 010efdf86315df1426bedb49d33834e9317abc455dcb738650fe2f6289552e93. Public installation acquisition and installed catalogue qualification remain unverified; deployed cadence remains with #1563 and venue automation with #889.

**Conformance / action:** Retain named default/explicit privilege, input, discarded-state, signal/exit and timeout cases and direct network-off attempts at a functioning owned receiver. Shipped systrap/KVM typed outcomes and output details rely on matching procedure assertions; separate raw records are absent. Physical VZ typed results and streams are retained. The failed Kali execution and earlier failed attempts remain failed. Accepted platform executions do not establish deployed recurrence.

**Effort:** M. **Comments:** Missing proxy environment variables alone do not prove containment; foundation for new engines.

**Owner / remaining work:** [#1562](https://github.com/craigbalding/safeyolo/issues/1562). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/host/job_sandbox.py).

**Assurance decisions:** `other_sinks_and_launch`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/blackbox/host/job_sandbox.py::main](../tests/blackbox/host/job_sandbox.py#L358) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `job-sandbox`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `kvm` section `job-sandbox`; default `vz` section `job-sandbox`.

### BB-17 — Disposable-job network authority

**What and why:** Gate/service scopes constrain job effects; teardown ends delegated authority.

**Audit coverage:** Maintained installed section; scheduled systrap selector. [Manual Ubuntu systrap procedure accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6905097277); [prepared public-shell run 18861 accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6924137097) at controller 50c62547, production 607d8488, original runsc 65645198 and sentry f29a1416. [Shipped systrap jobs accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6933305891) and [shipped KVM jobs accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6934606070) at controller b0fa383677936be1e32582bb440b26ccefa09451, Linux AMD64 production 1a8c698e6ca23f83655a2801c10e99f4d24a6829 and guest archive 1fb64d224df243e24bddbab42a4b1c12b876712270ae5eb59822cdb4c5f8febe. [Physical Apple Virtualization.framework (VZ) jobs accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6938258553) at controller 899cd7313865287e766311b054ba0b18af810615, Darwin ARM64 production 1a8c698e6ca23f83655a2801c10e99f4d24a6829, standard guest source e138ebefba90919311e9e60cc272b140e78b5d61, index 712ef9468f4383945b5a4484c45d6c8d20a062fbcf1cb3351bc4e9b86012d2db and archive 010efdf86315df1426bedb49d33834e9317abc455dcb738650fe2f6289552e93. Public installation acquisition and installed catalogue qualification remain unverified; deployed cadence remains with #1563 and venue automation with #889.

**Conformance / action:** Retain exact scoped origin counts, credential replacement, live revocation, timeout/cancellation, old/new delegated-connection refusal, native audit attribution and listener cleanup. Shipped systrap/KVM and physical VZ acceptance retains matching source assertions and completed checkpoints for lifecycle CLI exits, delegated refusal and audit; separate teardown/audit transcripts are absent. Earlier failed attempts remain failed; deployed recurrence remains unproved.

**Effort:** M. **Comments:** Origin counts and credential replacement already exist.

**Owner / remaining work:** [#1562](https://github.com/craigbalding/safeyolo/issues/1562). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/host/job_network.py).

**Assurance decisions:** `authorization`, `credentials`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/blackbox/host/job_network.py::main](../tests/blackbox/host/job_network.py#L453) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `job-network`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `kvm` section `job-network`; default `vz` section `job-network`.

### BB-18 — Local peer support

**What and why:** Granted target/action/current-run scope, expiry and revocation constrain effects.

**Audit coverage:** The standalone real-guest systrap journey with independently read target canaries is accepted at its [recorded revision](https://github.com/craigbalding/safeyolo/issues/1561#issuecomment-6943564850). The current runner selects this journey; deployed cadence remains unverified.

**Conformance / action:** Retain guest-root, replay, narrowing, expiry/revocation and stale-run controls. Verify recurring execution separately from the accepted standalone run.

**Effort:** M. **Comments:** Retain guest-root, replay, narrowing and stale-generation coverage.

**Owner / remaining work:** [#1561](https://github.com/craigbalding/safeyolo/issues/1561). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/installed_peer_support.py).

**Assurance decisions:** `management_evidence`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/blackbox/installed_peer_support.py::main](../tests/blackbox/installed_peer_support.py#L348) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `peer-support`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections).
- [tests/proxy_contracts/test_support_audit_recovery.py](../tests/proxy_contracts/test_support_audit_recovery.py#L108) — Native Linux process; synthetic saved support receipts. Evidence: Real recovery worker and audit sink; kernel file-open observations; no guest execution or grant authorization proof.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-support-audit-recovery-py).

### BB-19 — Delegated approvals / route exceptions

**What and why:** Helpers decide only permitted typed actions for the exact principal, run and route.

**Audit coverage:** The standalone deterministic installed helper/worker journey is accepted at its [recorded revision](https://github.com/craigbalding/safeyolo/issues/1561#issuecomment-6943009258). Native process controller tests and the installed selector remain available; deployed cadence remains unverified.

**Conformance / action:** Retain exact network/gateway effects, wrong principal/route/run, expiry/revocation and no decision replay. Verify recurring execution separately; model/human modes remain optional.

**Effort:** M. **Comments:** Model/human modes remain optional; reuse native route-challenge coverage.

**Owner / remaining work:** [#1561](https://github.com/craigbalding/safeyolo/issues/1561). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/installed_shared_approvals.py).

**Assurance decisions:** `management_evidence`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_gateway_scope.py](../tests/proxy_contracts/test_gateway_scope.py#L83) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-gateway-scope-py).
- [tests/proxy_contracts/test_gateway_risk_approval.py](../tests/proxy_contracts/test_gateway_risk_approval.py#L224) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-gateway-risk-approval-py).
- [tests/proxy_contracts/test_service_route_challenge.py](../tests/proxy_contracts/test_service_route_challenge.py#L126) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-service-route-challenge-py).
- [tests/proxy_contracts/test_shared_operator_approval.py](../tests/proxy_contracts/test_shared_operator_approval.py#L133) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-shared-operator-approval-py).
- [tests/proxy_contracts/test_operator_consumer_approval.py](../tests/proxy_contracts/test_operator_consumer_approval.py#L171) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-operator-consumer-approval-py).
- [tests/proxy_contracts/test_installed_shared_approvals.py](../tests/proxy_contracts/test_installed_shared_approvals.py#L32) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-installed-shared-approvals-py).
- [tests/proxy_contracts/test_guard_approval_audit.py](../tests/proxy_contracts/test_guard_approval_audit.py#L39) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-guard-approval-audit-py).
- [tests/proxy_contracts/test_github_factory_access.py](../tests/proxy_contracts/test_github_factory_access.py#L93) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-github-factory-access-py).
- [tests/proxy_contracts/test_control_updates.py](../tests/proxy_contracts/test_control_updates.py#L111) — Native signals process; optional prepared Linux sandbox jobs. Evidence: Signed native candidates, owned NATS and controlled route requests; real isolated checks require the selected installed host.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-control-updates-py).
- [tests/blackbox/installed_access.py::main](../tests/blackbox/installed_access.py#L704) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `access`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `vz` section `access`.
- [tests/blackbox/installed_shared_approvals.py::main](../tests/blackbox/installed_shared_approvals.py#L1468) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: manual; no recurring selector resolved.
- [tests/blackbox/installed_shared_approvals.py::deterministic_exchange](../tests/blackbox/installed_shared_approvals.py#L348) — Two actual Linux/systrap guests; deterministic typed decisions. Evidence: Worker and helper requests, exact network/gateway effects, wrong principal/route, expiry/revocation and run turnover; no model or human decision.
  Selection: default `systrap` section `shared-approvals`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections).
- [tests/proxy_contracts/test_shared_authority_assurance.py](../tests/proxy_contracts/test_shared_authority_assurance.py#L28) — Native proxy processes; controlled backend births and guest transport. Evidence: The actual deterministic controller, typed decisions and independently served origin effects; no real-guest claim.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-shared-authority-assurance-py).
- [tests/proxy_contracts/test_project_launch.py](../tests/proxy_contracts/test_project_launch.py#L63) — Native Linux/macOS CLI/proxy and PTY; no guest or provider execution. Evidence: Exact project review, choices, current authority, source changes and interrupted terminal recovery through existing owners.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-project-launch-py).
- [tests/proxy_contracts/test_native_desktop_approvals.py](../tests/proxy_contracts/test_native_desktop_approvals.py#L30) — Native Linux CLI/proxy processes and real owned namespaces; no installed guest or graphical presentation. Evidence: Controlled guest commands and opener; real PTY, authority, HTTP/WebSocket transport, source revocation, expiry and canonical interrupted-outcome recovery.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-desktop-approvals-py).
- [tests/proxy_contracts/test_native_desktop.py](../tests/proxy_contracts/test_native_desktop.py#L106) — Native Linux CLI/proxy processes and real owned namespaces; no installed guest or graphical presentation. Evidence: Controlled guest commands and opener; real PTY, authority, HTTP/WebSocket transport, source revocation, expiry and canonical interrupted-outcome recovery.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-desktop-py).
- [tests/proxy_contracts/test_native_desktop_delegation.py](../tests/proxy_contracts/test_native_desktop_delegation.py#L45) — Native Linux CLI/proxy processes and real owned namespaces; no installed guest or graphical presentation. Evidence: Controlled guest commands and opener; real PTY, authority, HTTP/WebSocket transport, source revocation, expiry and canonical interrupted-outcome recovery.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-desktop-delegation-py).
- [tests/proxy_contracts/test_native_web_publication.py](../tests/proxy_contracts/test_native_web_publication.py#L19) — Native Linux CLI/proxy processes and real owned namespaces; no installed guest or graphical presentation. Evidence: Controlled guest commands and opener; real PTY, authority, HTTP/WebSocket transport, source revocation, expiry and canonical interrupted-outcome recovery.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-web-publication-py).
- [tests/proxy_contracts/test_native_desktop_optional.py](../tests/proxy_contracts/test_native_desktop_optional.py#L39) — Real disposable Linux X/VNC/bridge processes and explicit browser/model opt-ins; controlled backend, not an installed guest or operator-device journey; absent tools remain skipped. Evidence: Real application/component identities across proxy restart, transport repair, display replacement and presentation failure; bounded viewer/health descriptor observations; existing browser/model journeys and typed approval owner.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-desktop-optional-py).
- [tests/proxy_contracts/test_native_expiry.py](../tests/proxy_contracts/test_native_expiry.py#L47) — Native Linux CLI/proxy; controlled owned guest and Mattermost; no installed guest or macOS UI. Evidence: Existing PTY, NATS and HTTP drivers; current expiry, cancelled/stale confirmations, duplicate clicks and audit.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-expiry-py).

### BB-20 — Agent-provided services

**What and why:** Only authorized callers/peers reach the service; a stopped provider cannot cause fallback.

**Audit coverage:** The standalone two-guest journey is accepted at its [recorded revision](https://github.com/craigbalding/safeyolo/issues/1561#issuecomment-6941122401). The systrap runner selects the driver; deployed cadence remains unverified.

**Conformance / action:** Retain exact delivery, caller/peer/method/path/port scope, revocation, closed/stopped provider and a live zero-hit fallback observer.

**Effort:** S–M. **Comments:** Trusted receiver identity, revocation and zero-hit fallback are already observed.

**Owner / remaining work:** [#1561](https://github.com/craigbalding/safeyolo/issues/1561). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/installed_provider.py).

**Assurance decisions:** `provider_services`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_gateway_provider.py](../tests/proxy_contracts/test_gateway_provider.py#L61) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-gateway-provider-py).
- [tests/proxy_contracts/test_native_provider_recovery.py](../tests/proxy_contracts/test_native_provider_recovery.py#L109) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-provider-recovery-py).
- [tests/blackbox/installed_state_transition.py::main](../tests/blackbox/installed_state_transition.py#L596) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `continuity`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `vz` section `continuity`.
- [tests/blackbox/installed_provider.py::main](../tests/blackbox/installed_provider.py#L424) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `provider`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections).

### BB-21 — Nested Docker / gateway

**What and why:** Extra guest privileges remain contained; Docker API scopes constrain actual effects.

**Audit coverage:** Maintained installed section; scheduled systrap selector. [Manual gateway effects accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6913325766); [fresh-token provider-stop observation accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6914345354); [bounded build/initial application accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6918014934); [retained application continuation accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6922996148); [bounded public pull accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6928512058); [gateway continuation accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6929891544); [prepared public-wrapper run 18935 accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6930793693) at controller 5893892b, production 607d8488 and complete qualified ae76 runtime. [Shipped systrap Docker result accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6933640925) at controller b0fa383677936be1e32582bb440b26ccefa09451, Linux AMD64 production 1a8c698e6ca23f83655a2801c10e99f4d24a6829 and guest archive 1fb64d224df243e24bddbab42a4b1c12b876712270ae5eb59822cdb4c5f8febe. Applicable KVM/VZ proof remains unqualified. Public installation acquisition and installed catalogue qualification remain unverified; deployed cadence remains with #1563 and venue automation with #889.

**Conformance / action:** Prepared and shipped Ubuntu systrap proof cover the uninterrupted ten-checkpoint wrapper, provider-to-gateway transition, privileged inner containment, joined outbound/origin observations, Docker effects, adjacent refusal, revocation, daemon/provider failure and application persistence/deletion. Individual shipped Docker step output is checked by matching source assertions; raw stdout is not separately retained. Prepared-runtime acceptance and supplier comparison remain distinct from the shipped execution; neither establishes public installation acquisition or deployed recurrence. Failed run 18910 and earlier failed/setup attempts remain failed.

**Effort:** L. **Comments:** This is a distinct privilege configuration.

**Owner / remaining work:** [#1562](https://github.com/craigbalding/safeyolo/issues/1562). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/installed_docker_preflight.py).

**Assurance decisions:** `other_sinks_and_launch`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/blackbox/installed_docker_preflight.py::main](../tests/blackbox/installed_docker_preflight.py#L1431) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `docker`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections).

### BB-22 — Live mounts / removal

**What and why:** Only approved paths/modes are exposed; removal truthfully reports remaining access.

**Audit coverage:** Maintained installed section; scheduled systrap selector. [Manual Ubuntu systrap journey accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6887897586). [Prepared public-shell mounts accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6932179534) at controller b0fa383677936be1e32582bb440b26ccefa09451, production 607d8488a7fdc5c0c6ada605077ca99b4cb21682, original runsc 65645198 and sentry f29a1416, guest archive 1fb64d224df243e24bddbab42a4b1c12b876712270ae5eb59822cdb4c5f8febe. [Shipped systrap mounts accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6933640925) and [shipped KVM mounts accepted](https://github.com/craigbalding/safeyolo/issues/1562#issuecomment-6934606070) at controller b0fa383677936be1e32582bb440b26ccefa09451, Linux AMD64 production 1a8c698e6ca23f83655a2801c10e99f4d24a6829 and guest archive 1fb64d224df243e24bddbab42a4b1c12b876712270ae5eb59822cdb4c5f8febe. The physical VZ mount attempt stopped before invocation at third-listener admission; physical mount execution remains unproved. Public installation acquisition and installed catalogue qualification remain unverified; deployed cadence remains with #1563 and venue automation with #889.

**Conformance / action:** Preserve the accepted public-command journey with read-only/protected/reserved/stale refusals, busy file, working directory and memory map refusals, four actual detachments and eight process exits, saved/live intent after restart and unaffected peers/host files. Busy refusal is not removal. Failed preparation 18949 and 19223, the earlier shipped setup failures and their observer limits remain. Physical VZ execution, installed catalogue qualification and deployed recurrence remain unproved.

**Effort:** M. **Comments:** Retain busy-file refusal, real detach and unaffected-peer evidence.

**Owner / remaining work:** [#1562](https://github.com/craigbalding/safeyolo/issues/1562). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/nested-linux/live_mount_backend_proof.py).

**Assurance decisions:** `other_sinks_and_launch`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/nested-linux/live_mount_backend_proof.py::run_proof](../tests/nested-linux/live_mount_backend_proof.py#L108) — Linux nested installed live mount; user/root backend-specific probes. Evidence: Real nested guests; manual venue.
  Selection: default `systrap` section `mounts`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `kvm` section `mounts`; default `vz` section `mounts`.

### BB-23 — Desktop / service sharing

**What and why:** Unlock/session authority binds to the target; expiry/revocation/stop ends access under the advertised lifecycle.

**Audit coverage:** The standalone installed viewer/session journey is accepted at its [recorded controller e940ae38 and production 607d8488](https://github.com/craigbalding/safeyolo/issues/1561#issuecomment-6947528574). Native controls remain separate; deployed cadence remains unverified.

**Conformance / action:** Retain live VNC bytes, invalid session/target, active-viewer revocation/expiry, stale-run refusal and independent-source preservation. Verify recurring execution separately.

**Effort:** M. **Comments:** No visual UI automation is required.

**Owner / remaining work:** [#1561](https://github.com/craigbalding/safeyolo/issues/1561). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/installed_access.py).

**Assurance decisions:** `management_evidence`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_desktop_waiting_page.py](../tests/proxy_contracts/test_desktop_waiting_page.py#L144) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-desktop-waiting-page-py).
- [tests/blackbox/installed_access.py::main](../tests/blackbox/installed_access.py#L704) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `access`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `vz` section `access`.
- [tests/proxy_contracts/test_native_desktop_approvals.py](../tests/proxy_contracts/test_native_desktop_approvals.py#L30) — Native Linux CLI/proxy processes and real owned namespaces; no installed guest or graphical presentation. Evidence: Controlled guest commands and opener; real PTY, authority, HTTP/WebSocket transport, source revocation, expiry and canonical interrupted-outcome recovery.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-desktop-approvals-py).
- [tests/proxy_contracts/test_native_desktop.py](../tests/proxy_contracts/test_native_desktop.py#L106) — Native Linux CLI/proxy processes and real owned namespaces; no installed guest or graphical presentation. Evidence: Controlled guest commands and opener; real PTY, authority, HTTP/WebSocket transport, source revocation, expiry and canonical interrupted-outcome recovery.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-desktop-py).
- [tests/proxy_contracts/test_native_desktop_delegation.py](../tests/proxy_contracts/test_native_desktop_delegation.py#L45) — Native Linux CLI/proxy processes and real owned namespaces; no installed guest or graphical presentation. Evidence: Controlled guest commands and opener; real PTY, authority, HTTP/WebSocket transport, source revocation, expiry and canonical interrupted-outcome recovery.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-desktop-delegation-py).
- [tests/proxy_contracts/test_native_web_publication.py](../tests/proxy_contracts/test_native_web_publication.py#L19) — Native Linux CLI/proxy processes and real owned namespaces; no installed guest or graphical presentation. Evidence: Controlled guest commands and opener; real PTY, authority, HTTP/WebSocket transport, source revocation, expiry and canonical interrupted-outcome recovery.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-web-publication-py).
- [tests/proxy_contracts/test_native_desktop_optional.py](../tests/proxy_contracts/test_native_desktop_optional.py#L39) — Real disposable Linux X/VNC/bridge processes and explicit browser/model opt-ins; controlled backend, not an installed guest or operator-device journey; absent tools remain skipped. Evidence: Real application/component identities across proxy restart, transport repair, display replacement and presentation failure; bounded viewer/health descriptor observations; existing browser/model journeys and typed approval owner.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-desktop-optional-py).
- [tests/proxy_contracts/test_native_expiry.py](../tests/proxy_contracts/test_native_expiry.py#L47) — Native Linux CLI/proxy; controlled owned guest and Mattermost; no installed guest or macOS UI. Evidence: Existing PTY, NATS and HTTP drivers; current expiry, cancelled/stale confirmations, duplicate clicks and audit.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-expiry-py).

### BB-24 — Coord ownership / review / output authority

**What and why:** Ownership/review cannot be forged; evidence cannot authorize a different output or generation. Message addressing selects attention; receive-authorized room members share the same retained history.

**Audit coverage:** Prior acceptance at the [original f15e execution](https://github.com/craigbalding/safeyolo/issues/1561#issuecomment-6944537893) covers its recorded native cases, using real NATS without a guest. The scheduled Linux contract job also selects the attention/history receipt witness; deployed cadence remains unverified. Basic guest messaging is a separate narrower control.

**Conformance / action:** Retain exact selected/executed case receipts and independent acceptance; process tests do not prove a guest or deployed cadence.

**Effort:** M. **Comments:** Retain special-venue limitations; basic messaging is a narrower claim. The native receipt witness compares targeted, room and silent sends across three authenticated members, then refuses history and attention reads after membership revocation. This exercises room authority and real NATS without a guest; it does not establish client interruption or deployed cadence.

**Owner / remaining work:** [#1561](https://github.com/craigbalding/safeyolo/issues/1561). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/proxy/tests/native_coord/reviews.rs).

**Assurance decisions:** `management_evidence`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_native_coord_adoption.py](../tests/proxy_contracts/test_native_coord_adoption.py#L72) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-coord-adoption-py).
- [tests/proxy_contracts/test_native_records.py](../tests/proxy_contracts/test_native_records.py#L62) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-records-py).
- [tests/proxy_contracts/test_native_work_context.py](../tests/proxy_contracts/test_native_work_context.py#L152) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-work-context-py).
- [tests/proxy_contracts/test_native_coord_operator.py](../tests/proxy_contracts/test_native_coord_operator.py#L107) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-coord-operator-py).
- [tests/proxy_contracts/test_installed_coord_events.py](../tests/proxy_contracts/test_installed_coord_events.py#L24) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-installed-coord-events-py).
- [tests/proxy_contracts/test_native_factory_cli.py](../tests/proxy_contracts/test_native_factory_cli.py#L154) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-factory-cli-py).
- [tests/proxy_contracts/test_native_harness_attention.py](../tests/proxy_contracts/test_native_harness_attention.py#L87) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-harness-attention-py).
- [tests/proxy_contracts/test_watch_stream_recovery.py](../tests/proxy_contracts/test_watch_stream_recovery.py#L92) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-watch-stream-recovery-py).
- [tests/proxy_contracts/test_work_timeline.py](../tests/proxy_contracts/test_work_timeline.py#L257) — Native process; Linux/macOS; host identity. Evidence: Authenticated Agent API, MCP and explicit CLI with owned NATS; optional offline canonical Work snapshot.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-work-timeline-py).
- [tests/proxy_contracts/test_timeline_journey.py](../tests/proxy_contracts/test_timeline_journey.py#L179) — Native process; Linux/macOS; host identity. Evidence: Real native CLI and PTY with frozen synthetic HTTP replies, plus an owned Coord/NATS journey; frozen replies do not witness supervisor scheduling.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-timeline-journey-py).
- [tests/proxy_contracts/test_factory_monitor.py](../tests/proxy_contracts/test_factory_monitor.py#L45) — Native process; Linux/macOS; host identity. Evidence: Real native CLI and PTY with frozen synthetic HTTP replies, plus an owned Coord/NATS journey; frozen replies do not witness supervisor scheduling.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-factory-monitor-py).
- [tests/blackbox/installed_access.py::main](../tests/blackbox/installed_access.py#L704) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `systrap` section `access`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections); default `vz` section `access`.
- [tests/blackbox/native_authority.py::main](../tests/blackbox/native_authority.py#L149) — Curated Coord cases on Linux or explicitly selected installed host-executor cases on Unix. Evidence: Per-control procedure receipts and exact executed cases with separate test/product/probe identities; process evidence without whole-workflow or Windows acceptance.
  Selection: [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only); step matrix.os == 'ubuntu-latest'`).
- [proxy/tests/native_coord/reviews.rs](../proxy/tests/native_coord/reviews.rs#L100) — Native Rust; host OS/cfg and ignore attributes are retained per source. Evidence: Real instances/NATS; controlled run adapters.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-reviews-rs).
- [proxy/tests/native_coord/work.rs](../proxy/tests/native_coord/work.rs#L39) — Native Rust; host OS/cfg and ignore attributes are retained per source. Evidence: Real instances/NATS; controlled run adapters.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-work-rs).
- [proxy/tests/native_coord/outputs.rs](../proxy/tests/native_coord/outputs.rs#L23) — Native Rust; host OS/cfg and ignore attributes are retained per source. Evidence: Real instances/NATS; controlled run adapters.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-outputs-rs).
- [proxy/tests/native_coord/attestations.rs](../proxy/tests/native_coord/attestations.rs#L43) — Native Rust; host OS/cfg and ignore attributes are retained per source. Evidence: Real instances/NATS; controlled run adapters.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-attestations-rs).
- [tests/proxy_contracts/test_native_dispatch.py](../tests/proxy_contracts/test_native_dispatch.py#L47) — Native Coord/adapter; host identity. Evidence: Real NATS/HTTP with controlled external adapter and run fixtures; not a complete integrated before/after witness.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-dispatch-py).
- [tests/proxy_contracts/test_native_mattermost.py](../tests/proxy_contracts/test_native_mattermost.py#L405) — Native Coord/adapter; host identity. Evidence: Real NATS/HTTP with controlled external adapter and run fixtures; not a complete integrated before/after witness.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-mattermost-py).
- [tests/proxy_contracts/test_operational_events.py](../tests/proxy_contracts/test_operational_events.py#L122) — Native Coord/adapter; host identity. Evidence: Real NATS/HTTP with controlled external adapter and run fixtures; not a complete integrated before/after witness.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-operational-events-py).
- [proxy/tests/native_coord/catch_up.rs](../proxy/tests/native_coord/catch_up.rs#L3) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-catch-up-rs).
- [proxy/tests/native_coord/continuation.rs](../proxy/tests/native_coord/continuation.rs#L14) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-continuation-rs).
- [proxy/tests/native_coord/diagnostics.rs](../proxy/tests/native_coord/diagnostics.rs#L123) — Native Agent API/MCP; host process; controlled HTTP failures. Evidence: Actual native client and scoped audit reader; canned body/deadline variants. These tests do not establish an installed guest or real-agent journey..
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-diagnostics-rs).
- [proxy/tests/native_coord/factory.rs](../proxy/tests/native_coord/factory.rs#L69) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-factory-rs).
- [proxy/tests/native_coord/github.rs](../proxy/tests/native_coord/github.rs#L90) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-github-rs).
- [proxy/tests/native_coord/inventory.rs](../proxy/tests/native_coord/inventory.rs#L67) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-inventory-rs).
- [proxy/tests/native_coord/room_status.rs](../proxy/tests/native_coord/room_status.rs#L37) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-room-status-rs).
- [proxy/tests/native_coord/signals.rs](../proxy/tests/native_coord/signals.rs#L229) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-signals-rs).
- [proxy/tests/native_coord/stage0.rs](../proxy/tests/native_coord/stage0.rs#L87) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-stage0-rs).
- [proxy/tests/native_coord/supervision.rs](../proxy/tests/native_coord/supervision.rs#L126) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-supervision-rs).
- [proxy/tests/native_coord/upgrade.rs](../proxy/tests/native_coord/upgrade.rs#L63) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-upgrade-rs).

### BB-25 — Federation authority / TLS

**What and why:** Destination owns the grant; identity, partition, rotation and revocation cannot widen authority.

**Audit coverage:** Curated TLS/NATS cases and a real-guest-to-separate-instance systrap selector; installed acceptance remains incomplete.

**Conformance / action:** Verify destination-owned guest effects and refusals, retained partition/restart/revocation and rotation cases; live tailnet remains separate.

**Effort:** L. **Comments:** Reuse support, delegation and rotation fixtures.

**Owner / remaining work:** [#1561](https://github.com/craigbalding/safeyolo/issues/1561). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/proxy/tests/native_coord/federation.rs).

**Assurance decisions:** `management_evidence`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/blackbox/native_authority.py::main](../tests/blackbox/native_authority.py#L149) — Curated Coord cases on Linux or explicitly selected installed host-executor cases on Unix. Evidence: Per-control procedure receipts and exact executed cases with separate test/product/probe identities; process evidence without whole-workflow or Windows acceptance.
  Selection: [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only); step matrix.os == 'ubuntu-latest'`).
- [tests/blackbox/installed_federation.py::main](../tests/blackbox/installed_federation.py#L188) — Two actual systrap guests and a separate destination instance on the same Linux host. Evidence: Real TLS/NATS, destination operator history, exact delivery, wrong principal/instance and trust revocation; no live Tailscale claim.
  Selection: default `systrap` section `federation`; [systrap](../.github/workflows/blackbox.yml) (scheduled/manual; default `systrap` sections); [retained](../.github/workflows/installed-arm64.yml) (conditional CI; default `systrap` sections).
- [proxy/tests/native_coord/federation.rs](../proxy/tests/native_coord/federation.rs#L267) — Native Rust; host OS/cfg and ignore attributes are retained per source. Evidence: Real instances/NATS; controlled run adapters.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-federation-rs).
- [proxy/tests/native_coord/federation/guided.rs](../proxy/tests/native_coord/federation/guided.rs#L57) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-federation-guided-rs).
- [proxy/tests/native_coord/federation/modes.rs](../proxy/tests/native_coord/federation/modes.rs#L44) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-federation-modes-rs).
- [proxy/tests/native_coord/federation/operator.rs](../proxy/tests/native_coord/federation/operator.rs#L44) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-federation-operator-rs).
- [proxy/tests/native_coord/federation/reliability.rs](../proxy/tests/native_coord/federation/reliability.rs#L317) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-federation-reliability-rs).
- [proxy/tests/native_coord/federation/support.rs](../proxy/tests/native_coord/federation/support.rs#L197) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-federation-support-rs).
- [proxy/tests/native_coord/federation/support_audit.rs](../proxy/tests/native_coord/federation/support_audit.rs#L42) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-federation-support-audit-rs).
- [proxy/tests/native_coord/federation/support_authority.rs](../proxy/tests/native_coord/federation/support_authority.rs#L202) — Native Coord/NATS; host process; cfg and ignore annotations retain venue limits. Evidence: Real instances/NATS with controlled run-lifetime fixtures; not a real guest effect by itself.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-federation-support-authority-rs).

### BB-26 — Tailscale transport validation

**What and why:** Credentials are withheld without the correct node, interface and protected route.

**Audit coverage:** Maintained two-host refusal, live-source loss/recovery and destination-effect controllers with a fresh independent forwarding observer; protected execution pending.

**Conformance / action:** Execute wrong-node, isolated wrong-route/missing-interface, active source loss and restored-path phases; pair withheld bytes, canonical destination effects and owned cleanup.

**Effort:** L. **Comments:** Two-host bindings are supplied privately; isolated wrong-route/loss capability and deployed cadence remain unverified.

**Owner / remaining work:** [#1561](https://github.com/craigbalding/safeyolo/issues/1561). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/proxy/src/coord_rooms/federation/tailscale.rs).

**Assurance decisions:** `management_evidence`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/blackbox/installed_tailnet.py::main](../tests/blackbox/installed_tailnet.py#L523) — Manual two-host tailnet journey; real status, native CLI/Coord and unchanged source proxy/guest identities. Evidence: Fresh observer forwards to owned real NATS, brackets fixed phases on the source clock and forces an active reconnect. Destination verifies canonical effects, refused non-delivery and cleanup. Faults require authorized isolated contexts; no executed live-tailnet or scheduled coverage inferred.
  Selection: manual; no recurring selector resolved.
- [proxy/src/coord_rooms/federation/tailscale.rs](../proxy/src/coord_rooms/federation/tailscale.rs#L162) — Native Rust; host OS/cfg and ignore attributes are retained per source. Evidence: Unit fixtures for node/interface/route validation; not a live tailnet witness.
  Exact identities: [source inventory](#witness-proxy-src-coord-rooms-federation-tailscale-rs-coord-rooms-federation-tailscale-tests).

### BB-27 — External TCP ingress

**What and why:** Owner is fixed at accept; client traffic cannot impersonate a guest run or cross partitions.

**Audit coverage:** Real-wire native tests; recurring.

**Conformance / action:** Conformant: retain.

**Effort:** —. **Comments:** Unauthenticated external-client exposure is an explicit operator choice.

**Owner / remaining work:** [#1558](https://github.com/craigbalding/safeyolo/issues/1558). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/proxy/src/external_ingress/tests.rs).

**Assurance decisions:** `identity`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_native_ingress_observer.py](../tests/proxy_contracts/test_native_ingress_observer.py#L24) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-ingress-observer-py).
- [proxy/src/external_ingress/tests.rs](../proxy/src/external_ingress/tests.rs#L247) — Native Rust; host OS/cfg and ignore attributes are retained per source. Evidence: Real wire; independently owned local endpoints.
  Exact identities: [source inventory](#witness-proxy-src-external-ingress-tests-rs).

### BB-28 — Artifact integrity / archive confinement

**What and why:** Corrupt, incompatible or path-escaping inputs cannot activate or modify unrelated host paths.

**Audit coverage:** Real native-CLI BB in CI plus installed acquisition.

**Conformance / action:** Conformant: retain existing digest, size, path, link and metadata checks.

**Effort:** —. **Comments:** Valid BB evidence also lives outside tests/blackbox.

**Owner / remaining work:** [#1558](https://github.com/craigbalding/safeyolo/issues/1558). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/test_guest_acquisition.py).

**Assurance decisions:** `other_sinks_and_launch`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_native_managed_state.py](../tests/proxy_contracts/test_native_managed_state.py#L22) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-managed-state-py).
- [tests/test_guest_acquisition.py](../tests/test_guest_acquisition.py#L366) — Ordinary native CLI; Linux/macOS; host identity. Evidence: Owned OCI registry/archive fixtures and real native CLI; selected acquisition setup may use guest-only/rootfs helpers.
  Exact identities: [source inventory](#witness-tests-test-guest-acquisition-py).
- [tests/test_guest_upgrade.py](../tests/test_guest_upgrade.py#L67) — Ordinary native CLI; Linux/macOS; host identity. Evidence: Owned OCI registry/archive fixtures and real native CLI; selected acquisition setup may use guest-only/rootfs helpers.
  Exact identities: [source inventory](#witness-tests-test-guest-upgrade-py).
- [tests/test_component_upgrade.py](../tests/test_component_upgrade.py#L111) — Ordinary native CLI; Linux/macOS; host identity. Evidence: Owned OCI registry/archive fixtures and real native CLI; selected acquisition setup may use guest-only/rootfs helpers.
  Exact identities: [source inventory](#witness-tests-test-component-upgrade-py).
- [tests/test_linux_host.py](../tests/test_linux_host.py#L58) — Ordinary native CLI; Linux/macOS; host identity. Evidence: Owned OCI registry/archive fixtures and real native CLI; selected acquisition setup may use guest-only/rootfs helpers.
  Exact identities: [source inventory](#witness-tests-test-linux-host-py).
- [tests/blackbox/installed_storage.py::qualify](../tests/blackbox/installed_storage.py#L99) — Prepared native Linux installation; acquisition or prepared-guest reuse and two systrap boots with root/user persistence. Evidence: Rootless --boot uses the maintained pytest receipt and unavailable host sudo; standalone acquisition keeps its original scope. Both record actual package/guest/maps and owned cleanup; manual selection establishes no recurring cadence.
  Selection: manual; no recurring selector resolved.
- [tests/proxy_contracts/test_native_project_cli.py](../tests/proxy_contracts/test_native_project_cli.py#L92) — Native Linux/macOS host; no deployment or running proxy. Evidence: Matching native CLI; real files, shared definitions, private selections and terminal output.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-project-cli-py).
- [tests/proxy_contracts/test_project_launch.py](../tests/proxy_contracts/test_project_launch.py#L63) — Native Linux/macOS CLI/proxy and PTY; no guest or provider execution. Evidence: Exact project review, choices, current authority, source changes and interrupted terminal recovery through existing owners.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-project-launch-py).
- [proxy/project/src/choices.rs](../proxy/project/src/choices.rs#L100) — Production project component; read-only selected-directory discovery and typed choices. Evidence: Private component tests; actual directories and fixed/default/local requirement values.
  Exact identities: [source inventory](#witness-proxy-project-src-choices-rs-choices-tests).
- [proxy/project/src/tests.rs](../proxy/project/src/tests.rs#L23) — Production resolver component; Linux/macOS host filesystem. Evidence: Private resolver tests; real selected roots, symlinks, fixed content and local values.
  Exact identities: [source inventory](#witness-proxy-project-src-tests-rs).
- [proxy/project/src/adoption_tests.rs](../proxy/project/src/adoption_tests.rs#L45) — Production project component; selected deployment composition. Evidence: Private composition tests; retained controls, scope, local choices and unchanged unrelated fields.
  Exact identities: [source inventory](#witness-proxy-project-src-adoption-tests-rs).
- [tests/proxy_contracts/test_project_lifecycle.py](../tests/proxy_contracts/test_project_lifecycle.py#L53) — Matching native CLI/proxy; owned preparation, room, approval and gateway state; source fixtures do not boot a guest. Evidence: Existing CLI, PTY and NATS drivers; adopted identities, reviewed updates and retirement, shared contributions, original-operation recovery, runtime observations, local memory, exact Factory contracts and brief revisions.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-project-lifecycle-py).
- [tests/proxy_contracts/test_project_reconciliation.py](../tests/proxy_contracts/test_project_reconciliation.py#L56) — Matching native CLI/proxy; owned preparation, room, approval and gateway state; source fixtures do not boot a guest. Evidence: Existing CLI, PTY and NATS drivers; adopted identities, reviewed updates and retirement, shared contributions, original-operation recovery, runtime observations, local memory, exact Factory contracts and brief revisions.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-project-reconciliation-py).
- [tests/proxy_contracts/test_project_reconciliation_installed.py](../tests/proxy_contracts/test_project_reconciliation_installed.py#L48) — Matching native owners; the explicitly selected installed case adds two live Linux/gVisor guests with prepared platform inputs. Evidence: Three bound deployments across two projects and two worktrees; shared service operations, broader existing authority, local binding and definition drift, deliberate update, original-operation recovery, maintained-feed decisions and scoped retirement; retained guest identities and cleanup.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-project-reconciliation-installed-py).
- [proxy/project/src/lifecycle.rs](../proxy/project/src/lifecycle.rs#L147) — Production project component; read-only settings and readiness classification. Evidence: Private identity, fixed-model and authentication/readiness controls; no runtime claim.
  Exact identities: [source inventory](#witness-proxy-project-src-lifecycle-rs-lifecycle-tests).

### BB-29 — Named policy checks

**What and why:** Composition, evidence type, freshness and subject binding govern actual requests.

**Audit coverage:** Accepted #1543/#1544/#1546 fixtures; maintained named-checks and policy-recipe phases.

**Conformance / action:** Maintained native named-checks and pytest policy-recipe phases cover composition, binding, freshness, unknown/error, redirect and pending revocation. Preview observes zero assessed-target/dependency contact. The shared hyperlight_network.py host witness uses the same adopted job for direct and named calls across platform and Hyperlight engines. Its caller, scope and lifetime modes cover gate authority, dependency cycles, contact-free preview and bound cached evidence on the selected real host. The separate prepared native real-job case remains required and incomplete without its selected host.

**Effort:** L. **Comments:** Retain accepted [typed/composition proof](https://github.com/craigbalding/safeyolo/issues/1543#issuecomment-6854609584), [job/service proof](https://github.com/craigbalding/safeyolo/issues/1544#issuecomment-6858612088), #1546 and [maintained BB-29 acceptance](https://github.com/craigbalding/safeyolo/issues/1563#issuecomment-6901839101). The 30 nonignored native cases have [partial scheduled process evidence](https://github.com/craigbalding/safeyolo/actions/runs/43707854900/job/132807509327) at `d43ba93d`, before a later transport-test failure. The prepared real-job case was ignored. The focused receipt remains manual and incomplete without that case. These process/installed-layout selections boot no guest; no new installed-platform or live-provider pass is inferred.

**Owner / remaining work:** [#1563](https://github.com/craigbalding/safeyolo/issues/1563). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/issues/1543).

**Assurance decisions:** `authorization`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_native_network_policy.py](../tests/proxy_contracts/test_native_network_policy.py#L191) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-network-policy-py).
- [tests/proxy_contracts/test_agent_api_policy.py](../tests/proxy_contracts/test_agent_api_policy.py#L121) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-api-policy-py).
- [tests/proxy_contracts/test_agent_api_policy_yaml.py](../tests/proxy_contracts/test_agent_api_policy_yaml.py#L51) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-api-policy-yaml-py).
- [tests/proxy_contracts/test_policy_authoring.py](../tests/proxy_contracts/test_policy_authoring.py#L93) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-policy-authoring-py).
- [tests/proxy_contracts/test_native_policy_cli.py](../tests/proxy_contracts/test_native_policy_cli.py#L54) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-policy-cli-py).
- [tests/proxy_contracts/test_service_effect_assessment.py](../tests/proxy_contracts/test_service_effect_assessment.py#L36) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-service-effect-assessment-py).
- [tests/proxy_contracts/test_project_adoption.py](../tests/proxy_contracts/test_project_adoption.py#L76) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-project-adoption-py).
- [tests/proxy_contracts/test_control_updates.py](../tests/proxy_contracts/test_control_updates.py#L111) — Native signals process; optional prepared Linux sandbox jobs. Evidence: Signed native candidates, owned NATS and controlled route requests; real isolated checks require the selected installed host.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-control-updates-py).
- [proxy/src/jobs/proxy_stream.rs](../proxy/src/jobs/proxy_stream.rs#L147) — Native delegated proxy byte transport; host process. Evidence: Real proxy and owned origin; no guest client or VM execution.
  Exact identities: [source inventory](#witness-proxy-src-jobs-proxy-stream-rs-jobs-proxy-stream-tests).
- [tests/test_hyperlight_network_witness.py](../tests/test_hyperlight_network_witness.py#L48) — HTTP/HTTPS, shared engine scopes and authority/lifetime witness controls. Evidence: Retained Core observations, actual platform curl client over owned proxy sockets, and controlled job adapters with loopback HTTP/TLS, EOF, process-birth/backend teardown, endpoint, contact and cache assertions; no VM or installed authority claim.
  Exact identities: [source inventory](#witness-tests-test-hyperlight-network-witness-py).
- [tests/blackbox/host/hyperlight_network.py::main](../tests/blackbox/host/hyperlight_network.py#L972) — Manual installed public-network direct/named witness for the selected job engine. Evidence: Shared public HTTP/HTTPS cases select Hyperlight bundles or installed gVisor/VZ inputs. Separate scope/caller modes cover method/path/destination refusal, adopted gates, expiry, cycle and offline effects. The scope HTTP 302 case proves only a negative finding without following. The separate redirect mode follows one hop in each guest engine; Core selects the diagnostic NetworkRedirectCheck. It pairs allowed targets with scope removal and requires exact-run proxy denial plus no target contact. Lifetime mode retains Hyperlight direct/named cases and selects only platform named deadline/revocation cases, with held EOF, backend teardown, same-subject late-result discard, policy invalidation, expiry and subject/gate cache separation. Unrun modes/platforms remain unqualified, with no recurring maintained-run claim.
  Selection: manual; no recurring selector resolved.
- [proxy/src/http/policy_checks/execution_tests.rs](../proxy/src/http/policy_checks/execution_tests.rs#L127) — Native Rust; host OS/cfg and ignore attributes are retained per source. Evidence: Real native request/gateway; owned assessment service and origin.
  Exact identities: [source inventory](#witness-proxy-src-http-policy-checks-execution-tests-rs).
- [proxy/src/policy/checks.rs](../proxy/src/policy/checks.rs#L1556) — Native evaluator; process fixtures. Evidence: Composition, three-valued results, type/subject/version/freshness binding and offline preview; actual HTTP enforcement is separate.
  Exact identities: [source inventory](#witness-proxy-src-policy-checks-rs-policy-checks-tests).
- [proxy/src/policy/checks.rs](../proxy/src/policy/checks.rs#L2166) — Native recorded-evidence and candidate preview; process fixtures. Evidence: Recorded allow/deny/unknown/expiry, effective native controls and no preview budget charge.
  Exact identities: [source inventory](#witness-proxy-src-policy-checks-rs-policy-checks-fixture-tests).
- [proxy/src/policy/checks.rs](../proxy/src/policy/checks.rs#L2261) — Native numeric composition; process fixture. Evidence: Non-finite aggregation cannot create a positive finding.
  Exact identities: [source inventory](#witness-proxy-src-policy-checks-rs-policy-checks-composition-edge-tests).
- [proxy/src/policy/checks/execution/tests.rs](../proxy/src/policy/checks/execution/tests.rs#L1) — Native typed-result and captured-input boundary; process fixtures. Evidence: Exact captured GitHub evidence, adopted input mapping and caller-supplied provenance refusal; no live engine.
  Exact identities: [source inventory](#witness-proxy-src-policy-checks-execution-tests-rs).
- [proxy/src/coord_rooms/work/automatic_tests.rs](../proxy/src/coord_rooms/work/automatic_tests.rs#L514) — Native Work and HTTP service boundaries; process fixtures. Evidence: Real proxy/SQLite with independent helper-launch and service/effect counters; crash child and restart; uncertain dispatch is never automatically replayed.
  Exact identities: [source inventory](#witness-proxy-src-coord-rooms-work-automatic-tests-rs).
- [tests/proxy_contracts/test_check_publication_work.py](../tests/proxy_contracts/test_check_publication_work.py#L83) — Native Work and named-check APIs with the installed proxy; controlled missing service grants. Evidence: Execution settlement, generated independent review, held publication acceptance, caller input confinement and refused worker amendments/self-approval; upstream contact counter.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-check-publication-work-py).
- [tests/proxy_contracts/test_check_publication_recovery.py](../tests/proxy_contracts/test_check_publication_recovery.py#L339) — Native Work API and owned HTTPS provider; job execution requires SAFEYOLO_PUBLICATION_JOB_ROOT, preflight refusals require no guest runtime. Evidence: Additional adopted consumer, pinned inputs, read-only evidence, host token renewal/credential refusal, qualifying/failing findings, exact receipts, independent acceptance, provider-I/O changes, duplicate delivery, lost acknowledgment/restart and failed local commit; local contract evidence, no live GitHub enforcement.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-check-publication-recovery-py).

### BB-30 — Managed feeds

**What and why:** Invalid or stale refreshes cannot grant access contrary to configured policy.

**Audit coverage:** Accepted #1545 native CLI/proxy fixtures; maintained managed-feeds phase.

**Conformance / action:** Owned feed server covers acquisition, automatic membership change, malformed/partial/rejected updates, atomic last-valid activation, configured expiry, restart, rollback and recovery. Named-feed and local-list paths remain distinct witnesses.

**Effort:** M. **Comments:** Retain [feed proof](https://github.com/craigbalding/safeyolo/issues/1545#issuecomment-6858989106) and [maintained BB-30 acceptance](https://github.com/craigbalding/safeyolo/issues/1563#issuecomment-6901839101). All eight native feed cases have [partial scheduled process evidence](https://github.com/craigbalding/safeyolo/actions/runs/43707854900/job/132807509327) at `d43ba93d`, before a later transport-test failure. The focused receipt remains manual. Both paths run native processes in an installed layout, without a guest or public-package acquisition; no recurring installed-guest coverage is established.

**Owner / remaining work:** [#1563](https://github.com/craigbalding/safeyolo/issues/1563). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/issues/1545).

**Assurance decisions:** `policy_publication`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_native_network_policy.py](../tests/proxy_contracts/test_native_network_policy.py#L191) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-network-policy-py).
- [tests/proxy_contracts/test_agent_api_policy.py](../tests/proxy_contracts/test_agent_api_policy.py#L121) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-api-policy-py).
- [tests/proxy_contracts/test_agent_api_policy_yaml.py](../tests/proxy_contracts/test_agent_api_policy_yaml.py#L51) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-agent-api-policy-yaml-py).
- [tests/proxy_contracts/test_policy_authoring.py](../tests/proxy_contracts/test_policy_authoring.py#L93) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-policy-authoring-py).
- [tests/proxy_contracts/test_native_policy_cli.py](../tests/proxy_contracts/test_native_policy_cli.py#L54) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-policy-cli-py).
- [tests/proxy_contracts/test_service_effect_assessment.py](../tests/proxy_contracts/test_service_effect_assessment.py#L36) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-service-effect-assessment-py).
- [tests/proxy_contracts/test_project_adoption.py](../tests/proxy_contracts/test_project_adoption.py#L76) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-project-adoption-py).
- [proxy/tests/native_policy_feeds.rs](../proxy/tests/native_policy_feeds.rs#L208) — Native CLI/proxy in an installed layout; owned feed server; no guest. Evidence: Real acquisition, refresh and request decisions with retained snapshot provenance and independent destination contact observations.
  Exact identities: [source inventory](#witness-proxy-tests-native-policy-feeds-rs).
- [tests/proxy_contracts/test_native_policy_feeds.py](../tests/proxy_contracts/test_native_policy_feeds.py#L188) — Native CLI/proxy in an installed layout; owned feed server; no guest. Evidence: Real acquisition, refresh and request decisions with retained snapshot provenance and independent destination contact observations.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-policy-feeds-py).

### BB-31 — Hyperlight capabilities

**What and why:** Both engines receive only adopted scoped capabilities; revoked/expired invocations cannot retain authority.

**Audit coverage:** Accepted #1549/#1550/#1552 engine fixtures; manual two-engine driver and native mediated-services phase.

**Conformance / action:** The shared real-engine driver covers permitted GitHub reads, destination/method/path/repository and socket/DNS/direct-IP/ABI refusal, finite limits, cancellation/revocation/shutdown and late completion. The hyperlight_network.py host witness adds public HTTP/TLS access without a Gateway grant, independent gate authority, scope and lifetime modes, and an explicit one-hop redirect mode for clients that follow redirects. It accepts the installed bundle or prepared platform runtime; job_network.py retains platform Gateway and direct lifecycle coverage. Per-engine checkpoints and owned cleanup are required. Native mediated-services tests alone establish no VM boundary.

**Effort:** L. **Comments:** Retain [maintained two-engine acceptance](https://github.com/craigbalding/safeyolo/issues/1563#issuecomment-6902006974), [engine evidence](https://github.com/craigbalding/safeyolo/issues/1552#issuecomment-6877115753) and [installed adoption proof](https://github.com/craigbalding/safeyolo/issues/1552#issuecomment-6877595456) at their recorded sources, profiles and Linux/Mac limits. The maintained execution used pinned accepted debug artifacts; it is not current-production qualification. Six native bridge cases have [partial scheduled process evidence](https://github.com/craigbalding/safeyolo/actions/runs/43707854900/job/132807509327) at `d43ba93d`, before a later transport-test failure; these cases prove no VM boundary. KVM/HVF, compatible artifacts and scoped GitHub credentials are explicit prerequisites for the manual two-engine driver. A missing engine or lifetimes-only run cannot complete its receipt. The selected AMD64 engine dispatch is deployed through the daily devstack rundeck caller. Its natural 19 November 2026 run 7fd9c86285a64d76af2ec5daaebad022 passed the engine phase; the five-dispatch adapter and cleanup returned zero. The independently reviewed recurrence receipt retains source, run and phase operands; no separate ARM64 recurrence is inferred. See the [independent AMD64 cadence disposition](https://github.com/craigbalding/safeyolo/issues/1563#issuecomment-6967616840).

**Owner / remaining work:** [#1563](https://github.com/craigbalding/safeyolo/issues/1563). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/issues/1550).

**Assurance decisions:** `foreign_and_embedded`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/test_hyperlight_adoption.py](../tests/test_hyperlight_adoption.py#L21) — Host job authoring and adoption; controlled adapters. Evidence: Controlled build/runner adapters; not a live Hyperlight boundary pass.
  Exact identities: [source inventory](#witness-tests-test-hyperlight-adoption-py).
- [tests/test_hyperlight_service_checker.py](../tests/test_hyperlight_service_checker.py#L48) — Host job authoring and adoption; controlled adapters. Evidence: Controlled build/runner adapters; not a live Hyperlight boundary pass.
  Exact identities: [source inventory](#witness-tests-test-hyperlight-service-checker-py).
- [tests/test_job_authoring.py](../tests/test_job_authoring.py#L61) — Host job authoring and adoption; controlled adapters. Evidence: Controlled build/runner adapters; not a live Hyperlight boundary pass.
  Exact identities: [source inventory](#witness-tests-test-job-authoring-py).
- [tests/test_hyperlight_proxy_client.py](../tests/test_hyperlight_proxy_client.py#L205) — HTTP/TLS client libraries and guest SSL packaging on the host CPU. Evidence: Real HTTP/OpenSSL/Rustls over fragmented fixture proxy bytes; optional assembled-image Python adapter; pinned-package and CPIO controls. No VM, native delegation, gate policy or isolation claim.
  Exact identities: [source inventory](#witness-tests-test-hyperlight-proxy-client-py).
- [tests/test_hyperlight_rootfs.py](../tests/test_hyperlight_rootfs.py#L49) — HTTP/TLS client libraries and guest SSL packaging on the host CPU. Evidence: Real HTTP/OpenSSL/Rustls over fragmented fixture proxy bytes; optional assembled-image Python adapter; pinned-package and CPIO controls. No VM, native delegation, gate policy or isolation claim.
  Exact identities: [source inventory](#witness-tests-test-hyperlight-rootfs-py).
- [proxy/src/jobs/proxy_stream.rs](../proxy/src/jobs/proxy_stream.rs#L147) — Native delegated proxy byte transport; host process. Evidence: Real proxy and owned origin; no guest client or VM execution.
  Exact identities: [source inventory](#witness-proxy-src-jobs-proxy-stream-rs-jobs-proxy-stream-tests).
- [tests/test_hyperlight_network_witness.py](../tests/test_hyperlight_network_witness.py#L48) — HTTP/HTTPS, shared engine scopes and authority/lifetime witness controls. Evidence: Retained Core observations, actual platform curl client over owned proxy sockets, and controlled job adapters with loopback HTTP/TLS, EOF, process-birth/backend teardown, endpoint, contact and cache assertions; no VM or installed authority claim.
  Exact identities: [source inventory](#witness-tests-test-hyperlight-network-witness-py).
- [tests/blackbox/host/hyperlight_network.py::main](../tests/blackbox/host/hyperlight_network.py#L972) — Manual installed public-network direct/named witness for the selected job engine. Evidence: Shared public HTTP/HTTPS cases select Hyperlight bundles or installed gVisor/VZ inputs. Separate scope/caller modes cover method/path/destination refusal, adopted gates, expiry, cycle and offline effects. The scope HTTP 302 case proves only a negative finding without following. The separate redirect mode follows one hop in each guest engine; Core selects the diagnostic NetworkRedirectCheck. It pairs allowed targets with scope removal and requires exact-run proxy denial plus no target contact. Lifetime mode retains Hyperlight direct/named cases and selects only platform named deadline/revocation cases, with held EOF, backend teardown, same-subject late-result discard, policy invalidation, expiry and subject/gate cache separation. Unrun modes/platforms remain unqualified, with no recurring maintained-run claim.
  Selection: manual; no recurring selector resolved.
- [tests/blackbox/host/hyperlight_adoption.py::main](../tests/blackbox/host/hyperlight_adoption.py#L170) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: manual; no recurring selector resolved.
- [tests/blackbox/host/hyperlight_services.py::main](../tests/blackbox/host/hyperlight_services.py#L992) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: manual; no recurring selector resolved.
- [proxy/src/jobs/hyperlight/tests.rs](../proxy/src/jobs/hyperlight/tests.rs#L71) — Native Rust; host OS/cfg and ignore attributes are retained per source. Evidence: Controlled executable-helper supervisor and real job/check/admission pipeline; no VM or Python checker execution.
  Exact identities: [source inventory](#witness-proxy-src-jobs-hyperlight-tests-rs).
- [proxy/src/jobs/mediated/tests.rs](../proxy/src/jobs/mediated/tests.rs#L31) — Native mediated job capabilities; host process. Evidence: Controlled runtime, artifact and credential fixtures; real native capability enforcement.
  Exact identities: [source inventory](#witness-proxy-src-jobs-mediated-tests-rs).
- [proxy/src/policy/checks/execution/tests.rs](../proxy/src/policy/checks/execution/tests.rs#L1) — Native typed-result and captured-input boundary; process fixtures. Evidence: Exact captured GitHub evidence, adopted input mapping and caller-supplied provenance refusal; no live engine.
  Exact identities: [source inventory](#witness-proxy-src-policy-checks-execution-tests-rs).

### BB-32 — Before/after enforcement

**What and why:** Required checks bind to the exact operation/output; follow-up effects are durable without unsafe external retry.

**Audit coverage:** Accepted #1551 native transition fixtures; maintained before-after phase.

**Conformance / action:** Real native Work/service boundaries cover omitted selectors, stale/substituted evidence, exact output replacement, pending revocation, committed-obligation recovery, crash after dispatch and explicit uncertainty without automatic replay. The hyperlight_adoption.py installed witness consumes the independently captured GitHub snapshot, derives and retains an output artifact, and exercises automatic output checks alongside required independent review. Generic job findings do not replace required source capture. Follow-up failure cannot undo the committed transition.

**Effort:** L. **Comments:** Retain [maintained BB-32 acceptance](https://github.com/craigbalding/safeyolo/issues/1563#issuecomment-6901839101). All eleven native transition cases have [partial scheduled process evidence](https://github.com/craigbalding/safeyolo/actions/runs/43707854900/job/132807509327) at `d43ba93d`, before a later transport-test failure. The focused receipt remains manual. Owned effect counters and controlled providers observe enforcement. These process results do not establish an external GitHub merge/release boundary or repeat #1552 installed factory proof.

**Owner / remaining work:** [#1563](https://github.com/craigbalding/safeyolo/issues/1563). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/issues/1551).

**Assurance decisions:** `external_effects`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_native_coord_adoption.py](../tests/proxy_contracts/test_native_coord_adoption.py#L72) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-coord-adoption-py).
- [tests/proxy_contracts/test_native_records.py](../tests/proxy_contracts/test_native_records.py#L62) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-records-py).
- [tests/proxy_contracts/test_native_work_context.py](../tests/proxy_contracts/test_native_work_context.py#L152) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-work-context-py).
- [tests/proxy_contracts/test_native_coord_operator.py](../tests/proxy_contracts/test_native_coord_operator.py#L107) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-coord-operator-py).
- [tests/proxy_contracts/test_installed_coord_events.py](../tests/proxy_contracts/test_installed_coord_events.py#L24) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-installed-coord-events-py).
- [tests/proxy_contracts/test_native_factory_cli.py](../tests/proxy_contracts/test_native_factory_cli.py#L154) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-factory-cli-py).
- [tests/proxy_contracts/test_native_harness_attention.py](../tests/proxy_contracts/test_native_harness_attention.py#L87) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-harness-attention-py).
- [tests/proxy_contracts/test_watch_stream_recovery.py](../tests/proxy_contracts/test_watch_stream_recovery.py#L92) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-watch-stream-recovery-py).
- [proxy/tests/native_coord/reviews.rs](../proxy/tests/native_coord/reviews.rs#L100) — Native Rust; host OS/cfg and ignore attributes are retained per source. Evidence: Real instances/NATS; controlled run adapters.
  Exact identities: [source inventory](#witness-proxy-tests-native-coord-reviews-rs).
- [proxy/src/http/policy_checks/execution_tests.rs](../proxy/src/http/policy_checks/execution_tests.rs#L127) — Native Rust; host OS/cfg and ignore attributes are retained per source. Evidence: Real native request/gateway; owned assessment service and origin.
  Exact identities: [source inventory](#witness-proxy-src-http-policy-checks-execution-tests-rs).
- [tests/proxy_contracts/test_native_dispatch.py](../tests/proxy_contracts/test_native_dispatch.py#L47) — Native Coord/adapter; host identity. Evidence: Real NATS/HTTP with controlled external adapter and run fixtures; not a complete integrated before/after witness.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-dispatch-py).
- [tests/proxy_contracts/test_native_mattermost.py](../tests/proxy_contracts/test_native_mattermost.py#L405) — Native Coord/adapter; host identity. Evidence: Real NATS/HTTP with controlled external adapter and run fixtures; not a complete integrated before/after witness.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-mattermost-py).
- [tests/proxy_contracts/test_operational_events.py](../tests/proxy_contracts/test_operational_events.py#L122) — Native Coord/adapter; host identity. Evidence: Real NATS/HTTP with controlled external adapter and run fixtures; not a complete integrated before/after witness.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-operational-events-py).
- [proxy/src/policy/checks/execution/tests.rs](../proxy/src/policy/checks/execution/tests.rs#L1) — Native typed-result and captured-input boundary; process fixtures. Evidence: Exact captured GitHub evidence, adopted input mapping and caller-supplied provenance refusal; no live engine.
  Exact identities: [source inventory](#witness-proxy-src-policy-checks-execution-tests-rs).
- [proxy/src/coord_rooms/work/automatic_tests.rs](../proxy/src/coord_rooms/work/automatic_tests.rs#L514) — Native Work and HTTP service boundaries; process fixtures. Evidence: Real proxy/SQLite with independent helper-launch and service/effect counters; crash child and restart; uncertain dispatch is never automatically replayed.
  Exact identities: [source inventory](#witness-proxy-src-coord-rooms-work-automatic-tests-rs).
- [tests/proxy_contracts/test_check_publication_work.py](../tests/proxy_contracts/test_check_publication_work.py#L83) — Native Work and named-check APIs with the installed proxy; controlled missing service grants. Evidence: Execution settlement, generated independent review, held publication acceptance, caller input confinement and refused worker amendments/self-approval; upstream contact counter.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-check-publication-work-py).
- [tests/proxy_contracts/test_check_publication_recovery.py](../tests/proxy_contracts/test_check_publication_recovery.py#L339) — Native Work API and owned HTTPS provider; job execution requires SAFEYOLO_PUBLICATION_JOB_ROOT, preflight refusals require no guest runtime. Evidence: Additional adopted consumer, pinned inputs, read-only evidence, host token renewal/credential refusal, qualifying/failing findings, exact receipts, independent acceptance, provider-I/O changes, duplicate delivery, lost acknowledgment/restart and failed local commit; local contract evidence, no live GitHub enforcement.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-check-publication-recovery-py).
- [tests/proxy_contracts/test_native_expiry.py](../tests/proxy_contracts/test_native_expiry.py#L47) — Native Linux CLI/proxy; controlled owned guest and Mattermost; no installed guest or macOS UI. Evidence: Existing PTY, NATS and HTTP drivers; current expiry, cancelled/stale confirmations, duplicate clicks and audit.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-expiry-py).

### BB-33 — Rootless guest preparation

**What and why:** Install/update/cleanup needs no sudo after prerequisites and retains required metadata/usable guest behavior.

**Audit coverage:** Feasibility #1553 and all seven #1554 product criteria at 607d8488 are independently accepted. The maintained process/native-kernel and booted-guest phases at cb04eb10 have combined independent BB-33 acceptance under #1563.

**Conformance / action:** The manual rootless-preparation --execute selector runs native install/update/cache, active cancellation, failed-stage cleanup and existing-install preservation controls with recorded preparation and unavailable candidate sudo. It also runs the accepted default/distinct-map production metadata witness against the retained baseline. Every selected parameter case and setup/call/teardown must pass. The separate --boot selection reuses installed_storage.py and the prepared public guest for two systrap boots, root/user persistence, fresh-overlay checks and owned cleanup with host sudo unavailable. Without --execute or --boot, the selector remains a read-only digest-bound storage-receipt observer.

**Effort:** L. **Comments:** Retain [accepted feasibility](https://github.com/craigbalding/safeyolo/issues/1553#issuecomment-6892802583), [all-seven product acceptance](https://github.com/craigbalding/safeyolo/issues/1554#issuecomment-6899892091) and [combined maintained BB-33 acceptance](https://github.com/craigbalding/safeyolo/issues/1563#issuecomment-6901362593). The executable fixture requires prepared Linux AMD64 UID/GID1000, delegated default/distinct ranges, the retained baseline and four verified specimens. It imports small synthetic trees, observes native ACL/xattr/capability/set-ID effects and specific unsupported refusals, then cleans owned trees without sudo. The process phase proves native-kernel metadata; the separate boot phase proves gVisor usability, not new gVisor ACL/capability enforcement or macOS qualification. The boot phase verifies the retained archive/index, records package and runtime hashes, observes actual UID/GID maps and reuses the lower tree without download, import or reinstall. The retained storage receipt separately covers installation, repeat/cache, same-index upgrade and two usable systrap boots; its original setup failures and narrower metadata/failure limits remain. Product Mac usability does not prove normal shutdown; installed same-index upgrades do not prove changed guest bytes. The selected AMD64 rootless-process and rootless-boot phases are deployed through the daily devstack rundeck caller. Their natural 19 November 2026 run 7fd9c86285a64d76af2ec5daaebad022 returned zero with no timeout or truncation; the independently reviewed receipt retains the actual pins and phase operands. This does not extend the product or platform qualifications above. See the [independent AMD64 cadence disposition](https://github.com/craigbalding/safeyolo/issues/1563#issuecomment-6967616840). Missing prerequisites, omitted cases, observer or cleanup failure remain incomplete. Phase completion remains separate from independent control acceptance.

**Owner / remaining work:** [#1563](https://github.com/craigbalding/safeyolo/issues/1563). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/issues/1553).

**Assurance decisions:** `other_sinks_and_launch`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_native_managed_state.py](../tests/proxy_contracts/test_native_managed_state.py#L22) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-managed-state-py).
- [tests/test_guest_acquisition.py](../tests/test_guest_acquisition.py#L366) — Ordinary native CLI; Linux/macOS; host identity. Evidence: Owned OCI registry/archive fixtures and real native CLI; selected acquisition setup may use guest-only/rootfs helpers.
  Exact identities: [source inventory](#witness-tests-test-guest-acquisition-py).
- [tests/test_guest_upgrade.py](../tests/test_guest_upgrade.py#L67) — Ordinary native CLI; Linux/macOS; host identity. Evidence: Owned OCI registry/archive fixtures and real native CLI; selected acquisition setup may use guest-only/rootfs helpers.
  Exact identities: [source inventory](#witness-tests-test-guest-upgrade-py).
- [tests/test_component_upgrade.py](../tests/test_component_upgrade.py#L111) — Ordinary native CLI; Linux/macOS; host identity. Evidence: Owned OCI registry/archive fixtures and real native CLI; selected acquisition setup may use guest-only/rootfs helpers.
  Exact identities: [source inventory](#witness-tests-test-component-upgrade-py).
- [tests/test_linux_host.py](../tests/test_linux_host.py#L58) — Ordinary native CLI; Linux/macOS; host identity. Evidence: Owned OCI registry/archive fixtures and real native CLI; selected acquisition setup may use guest-only/rootfs helpers.
  Exact identities: [source inventory](#witness-tests-test-linux-host-py).
- [tests/blackbox/rootless_preparation.py::observe](../tests/blackbox/rootless_preparation.py#L50) — Retained native Linux storage observations; recorded ordinary host identity and systrap guest root/user. Evidence: Manual run-controls.sh rootless-preparation; canonical source/digest supplied separately; recorded operands checked without command replay or independent product acceptance.
  Selection: manual; no recurring selector resolved.
- [tests/blackbox/rootless_metadata.py::qualify](../tests/blackbox/rootless_metadata.py#L107) — Prepared Linux AMD64 ordinary UID/GID1000; native-kernel metadata and default/distinct UID/GID imports. Evidence: Manual rootless-preparation --execute; retained baseline/specimens, installed CLI and declared namespace preparation; no guest boot or deployed cadence inferred.
  Selection: manual; no recurring selector resolved.
- [tests/blackbox/installed_storage.py::qualify](../tests/blackbox/installed_storage.py#L99) — Prepared native Linux installation; acquisition or prepared-guest reuse and two systrap boots with root/user persistence. Evidence: Rootless --boot uses the maintained pytest receipt and unavailable host sudo; standalone acquisition keeps its original scope. Both record actual package/guest/maps and owned cleanup; manual selection establishes no recurring cadence.
  Selection: manual; no recurring selector resolved.

### BB-34 — Sudo disclosure

**What and why:** Exact privileged commands and reasons appear before existing consent and execution.

**Audit coverage:** Accepted #1555 fixtures; maintained sudo-disclosure pytest phase.

**Conformance / action:** Reuse exact preview/execution argument agreement, quoting, helper effects, consent/decline, fresh/cached/passwordless/refused authentication, early cleanup, failure/retry and prepared-host no-op cases.

**Effort:** M. **Comments:** Retain [disclosure proof](https://github.com/craigbalding/safeyolo/issues/1555#issuecomment-6874142655) and [maintained BB-34 acceptance](https://github.com/craigbalding/safeyolo/issues/1563#issuecomment-6901839101). Authentication uses controlled executors for current host preparation and command installation. Public-installer cases cover early rootless guest preparation without sudo; BB-33 owns its full metadata, cleanup and usability proof. The selected AMD64 sudo-disclosure phase is deployed through the daily devstack rundeck caller. Its natural 19 November 2026 run 7fd9c86285a64d76af2ec5daaebad022 returned zero with no timeout or truncation. The independently reviewed recurrence receipt retains exact source and phase operands; the authentication and macOS limits below remain. See the [independent AMD64 cadence disposition](https://github.com/craigbalding/safeyolo/issues/1563#issuecomment-6967616840). This is not production-host authentication or macOS qualification. Existing consent is unchanged.

**Owner / remaining work:** [#1563](https://github.com/craigbalding/safeyolo/issues/1563). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/issues/1555).

**Assurance decisions:** `other_sinks_and_launch`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_native_managed_state.py](../tests/proxy_contracts/test_native_managed_state.py#L22) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-managed-state-py).
- [tests/test_host_sudo.py](../tests/test_host_sudo.py#L41) — Host command disclosure; controlled subprocess adapter. Evidence: Controlled command/consent executor; not installed sudo proof.
  Exact identities: [source inventory](#witness-tests-test-host-sudo-py).
- [tests/test_public_installer.py::test_guest_cache_is_prepared_during_host_extraction_without_early_activation](../tests/test_public_installer.py#L884) — Public bootstrap composition; Linux ordinary account with guest sudo. Evidence: Owned registry, controlled host package and held rootless guest validation; no guest-preparation sudo or early activation; no public release acquisition.
  Exact identities: [source inventory](#witness-tests-test-public-installer-py-test-guest-cache-is-prepared-during-host-extraction-without-early-activation).

### BB-35 — Native target identity

**What and why:** The selected package/binary is the native implementation and actual runtime backend is identified.

**Audit coverage:** Strong recurring identity checks exist.

**Conformance / action:** Conformant: retain.

**Effort:** —. **Comments:** Record product, controller and guest identities separately; this is not the old mitmproxy target.

**Owner / remaining work:** [#1558](https://github.com/craigbalding/safeyolo/issues/1558). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/installed_host_smoke.py).

**Assurance decisions:** `identity`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_native_blackbox_lifecycle.py](../tests/proxy_contracts/test_native_blackbox_lifecycle.py#L36) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-blackbox-lifecycle-py).
- [tests/proxy_contracts/test_lifecycle_batch.py](../tests/proxy_contracts/test_lifecycle_batch.py#L258) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-lifecycle-batch-py).
- [tests/proxy_contracts/test_readiness.py](../tests/proxy_contracts/test_readiness.py#L13) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-readiness-py).
- [tests/proxy_contracts/test_first_agent_launch.py](../tests/proxy_contracts/test_first_agent_launch.py#L59) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-first-agent-launch-py).
- [tests/blackbox/host/native/test_installed_native.py](../tests/blackbox/host/native/test_installed_native.py#L38) — Installed host proxy; Linux/macOS; host identity. Evidence: Real selected native executable and owned origin.
  Exact identities: [source inventory](#witness-tests-blackbox-host-native-test-installed-native-py).
- [tests/blackbox/installed_ingress.py::main](../tests/blackbox/installed_ingress.py#L203) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: default `kvm` section `ingress`.
- [tests/blackbox/installed_host_smoke.py::main](../tests/blackbox/installed_host_smoke.py#L1002) — Installed driver; actual backend and identities recorded in its own report. Evidence: Real installed process/guest where the driver boots one; owned endpoints; no assertion that manual execution recurs.
  Selection: manual; no recurring selector resolved.
- [tests/proxy_contracts/test_public_arm_install_workflow.py](../tests/proxy_contracts/test_public_arm_install_workflow.py#L40) — Workflow/report fixtures; controlled installer adapters. Evidence: Controlled acquisition/report consumers; not a fresh installed native identity pass.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-public-arm-install-workflow-py).

### BB-36 — Required assertions executed

**What and why:** A missing prerequisite, skipped check or incomplete procedure cannot produce a complete receipt.

**Audit coverage:** Section/cleanup results exist; per-assertion accounting is partial.

**Conformance / action:** Extend per-phase machine-readable expected/executed checks by backend and guest identity, with explicit exclusions.

**Effort:** M. **Comments:** Named obligations; do not substitute total test counts or treat source inventory as execution.

**Owner / remaining work:** [#1558](https://github.com/craigbalding/safeyolo/issues/1558). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/c9543b5c68fd86d218e61e32320864b337c52b9d/tests/blackbox/run-tests.sh).

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/test_blackbox_execution_receipt.py](../tests/test_blackbox_execution_receipt.py#L22) — Receipt/catalogue fixtures; host identity. Evidence: Controlled reports and real fixture pytest; not product containment.
  Exact identities: [source inventory](#witness-tests-test-blackbox-execution-receipt-py).
- [tests/test_blackbox_catalogue.py](../tests/test_blackbox_catalogue.py#L21) — Receipt/catalogue fixtures; host identity. Evidence: Controlled reports and real fixture pytest; not product containment.
  Exact identities: [source inventory](#witness-tests-test-blackbox-catalogue-py).
- [tests/proxy_contracts/test_public_arm_install_workflow.py](../tests/proxy_contracts/test_public_arm_install_workflow.py#L40) — Workflow/report fixtures; controlled installer adapters. Evidence: Controlled acquisition/report consumers; not a fresh installed native identity pass.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-public-arm-install-workflow-py).

### BB-37 — Backend coverage

**What and why:** Applicable control outcomes recur on each supported backend.

**Audit coverage:** Systrap scheduled; KVM/VZ automation unfinished under #889.

**Conformance / action:** Complete existing #889 venue work and fill justified per-backend selection omissions.

**Effort:** M + host setup. **Comments:** Compare control outcomes, not counts; retain independent hardware deployment architecture.

**Owner / remaining work:** [#889](https://github.com/craigbalding/safeyolo/issues/889). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/issues/889).

**Current existence:** no maintained witness resolved. The owner above retains the missing control.


### BB-38 — Host-operation authority and native execution

**What and why:** Authenticated host operations retain exact scope and revision checks; native execution has observable bounds and cleanup.

**Audit coverage:** Native protocol and installed Unix fixtures, including adaptive application reads, fixed-service control, retained configuration effects, quiet/reviewed updates and dependency swaps. The Windows fixture selects packaged starters, machine/workload-user registry views, path aliases/reparse points, inherited handles, signed API isolation, catalogue updates/withdrawal, executable swaps, revocation/expiry, native bounds, controller crash recovery and storage limits. It retains canonical output and independent Windows service, file-identity and Job Object observations; platform results remain separate.

**Conformance / action:** Qualify all eight witness groups through installed interfaces. Independent acceptance at PR #1695/41b29878 covers useful progress and refused expansion, quiet updates and the selected fallback, measured cleanup/recovery, and real Windows starter categories, modes and advertised bounds. Complete native deployment/composition evidence and maintained coverage remain open.

**Effort:** L. **Comments:** The separately installed executor and independent host observers retain actual source, operating system, account, mode and output limits. Accepted evidence joins a real Linux sandbox to its co-located Linux target and a standalone macOS target over HTTPS, plus native Python-free Windows foreground and Windows Service runs. Windows proves every documented starter category, service status/start/stop/restart, Job Object memory/process/output/deadline bounds, protected paths, registry views, encoding and inherited handles; it does not claim disk/network containment, containment of delegated service effects, another architecture or a full Windows host stack. Linux adds whole-API scope refusals, cancellation/descendants, duplicate/lost-reply and crash reconciliation, expiry/revocation, adaptive investigation and stored-binding repair. Reuse the accepted #1675 finite Hyperlight/model and real-gVisor required-check evidence at their recorded limits; no general provider/platform cross-product is implied. An installed approved-stale journey now refuses both the original revisions and a fresh preparation carrying the earlier exact approval, with no new native job. Private assessment retains an unresolved full grant when four fixture operations lack annotations; the isolated characterised service pair reports same-resource match and different-resource non-match. A fresh four-job Windows continuation observes actual service consumption after each restart: the same-service edit is consumed; the different-resource edit changes only the other file, while a new service PID consumes the unchanged application bytes. The original 66 native rows remain preserved in the 70-row ledger, and both owned services stop afterward. Prior persistent effects and the original missing middle observation remain identified rather than reconstructed. A co-located physical macOS proxy/VZ guest/target reaches authenticated discovery, proposal and admission, but its required Seatbelt child exits71 with sandbox_apply denied; useful native execution there remains incomplete. Keep that actual facility failure visible without changing the host profile or claiming containment. Preserve the original uncertain results, persistent effects and explicit platform exceptions. See [the criterion disposition](https://github.com/craigbalding/safeyolo/issues/1677#issuecomment-7099825211). Missing required facilities leave the affected run incomplete.

**Owner / remaining work:** [#1677](https://github.com/craigbalding/safeyolo/issues/1677). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/issues/1677).

**Assurance decisions:** `authorization`, `other_sinks_and_launch`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [host-executor/tests/unix_native.rs](../host-executor/tests/unix_native.rs#L269) — Real Unix installed executor; local authenticated HTTP; explicit native prerequisites. Evidence: Independent file and socket observations plus canonical job/output and owned cgroup/service checks; ignored unless explicitly selected; no Windows or whole-workflow acceptance.
  Exact identities: [source inventory](#witness-host-executor-tests-unix-native-rs).
- [host-executor/tests/unix_native/linux_lifecycle.rs](../host-executor/tests/unix_native/linux_lifecycle.rs#L47) — Real Linux executor with owned bubblewrap, delegated cgroup and bounded filesystem fixtures. Evidence: Signed job/file routes and host observations cover background descendants, cancellation, deadline, restart and host-filesystem exhaustion; ignored unless explicitly selected; no macOS or Windows acceptance.
  Exact identities: [source inventory](#witness-host-executor-tests-unix-native-linux-lifecycle-rs).
- [host-executor/tests/unix_native/macos_lifecycle.rs](../host-executor/tests/unix_native/macos_lifecycle.rs#L57) — Real macOS executor with owned launchd, Seatbelt and bounded HFS filesystem fixtures. Evidence: Signed job/file routes and host observations cover daemonised descendants, cancellation, deadline, restart and host-filesystem exhaustion; ignored unless explicitly selected; no Linux, Windows or whole-issue acceptance.
  Exact identities: [source inventory](#witness-host-executor-tests-unix-native-macos-lifecycle-rs).
- [host-executor/tests/unix_native/delegated_forwarding.rs](../host-executor/tests/unix_native/delegated_forwarding.rs#L215) — Real Linux or macOS executor with an owned forwarding user service and installed assessor. Evidence: Independent service/socket observations distinguish helper lifetime from downstream persistence and retained forwarding from current authority; Linux covers pending-start cancellation/deadline/restart, macOS completed kickstart; ignored unless explicitly selected; no Windows or external-audience claim.
  Exact identities: [source inventory](#witness-host-executor-tests-unix-native-delegated-forwarding-rs).
- [proxy/tests/host_execution.rs](../proxy/tests/host_execution.rs#L175) — Controlled authenticated protocol, signatures, ledger and HTTP fixtures. Evidence: Protocol/component evidence; simulated dispatch does not establish native containment.
  Exact identities: [source inventory](#witness-proxy-tests-host-execution-rs).
- [proxy/src/policy_adoption_tests.rs](../proxy/src/policy_adoption_tests.rs#L20) — Controlled saved/runtime catalogue and gateway binding adoption. Evidence: Exact binding snapshots, rejected announcement stability and policy transaction rollback; no native execution claim.
  Exact identities: [source inventory](#witness-proxy-src-policy-adoption-tests-rs).
- [proxy/src/host_execution/gateway/tests.rs](../proxy/src/host_execution/gateway/tests.rs#L433) — Controlled gateway authentication, scope, dispatch and reply-loss fixtures. Evidence: Real gateway request parsing and controlled upstream; not a deployed target or native boundary.
  Exact identities: [source inventory](#witness-proxy-src-host-execution-gateway-tests-rs).
- [proxy/src/host_execution/gateway/task_action_tests.rs](../proxy/src/host_execution/gateway/task_action_tests.rs#L89) — Configured task/action admission and bounded checker fixtures. Evidence: Controlled check results and upstream dispatch counts; model measurements remain separate supplementary evidence.
  Exact identities: [source inventory](#witness-proxy-src-host-execution-gateway-task-action-tests-rs).
- [tests/blackbox/native_authority.py::main](../tests/blackbox/native_authority.py#L149) — Curated Coord cases on Linux or explicitly selected installed host-executor cases on Unix. Evidence: Per-control procedure receipts and exact executed cases with separate test/product/probe identities; process evidence without whole-workflow or Windows acceptance.
  Selection: [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only); step matrix.os == 'ubuntu-latest'`).

### BB-39 — Lookalike destination names

**What and why:** Homoglyph, mixed-script and internationalized-name checks apply to the host that policy matched, in every authority form, before a request leaves.

**Audit coverage:** Native process contract and Rust network-guard tests; CI.

**Conformance / action:** Native process and component witnesses are sufficient for this host-proxy decision; no installed-guest run is claimed.

**Effort:** S. **Comments:** The native process tests send equivalent host authorities through agent Unix sockets and observe both rejection before upstream contact and allowed forwarding. Another guest would exercise the same host-name decision; guest egress isolation remains a separate control.

**Owner / remaining work:** [#1743](https://github.com/craigbalding/safeyolo/issues/1743). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/e9d6fa08d0b69c3275d5820c53348a26fe95466e/tests/proxy_contracts/test_native_network_policy.py).

**Assurance decisions:** `authorization`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_native_network_policy.py::test_native_policy_homoglyph_checks_the_source_matching_host](../tests/proxy_contracts/test_native_network_policy.py#L271) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-network-policy-py-test-native-policy-homoglyph-checks-the-source-matching-host).
- [tests/proxy_contracts/test_native_network_policy.py::test_native_policy_homoglyph_authority_forms](../tests/proxy_contracts/test_native_network_policy.py#L296) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-network-policy-py-test-native-policy-homoglyph-authority-forms).
- [tests/proxy_contracts/test_native_network_policy.py::test_native_policy_raw_decodable_mixed_script_ace](../tests/proxy_contracts/test_native_network_policy.py#L386) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-native-network-policy-py-test-native-policy-raw-decodable-mixed-script-ace).
- [proxy/tests/network_guard.rs](../proxy/tests/network_guard.rs#L24) — Controlled network-guard decisions. Evidence: Real guard ordering over homoglyph, identity and budget gates; no network.
  Exact identities: [source inventory](#witness-proxy-tests-network-guard-rs).
- [proxy/tests/host_names.rs](../proxy/tests/host_names.rs#L1) — Decoded host-name handoff to the network guard. Evidence: Production codec and guard; no network.
  Exact identities: [source inventory](#witness-proxy-tests-host-names-rs).
- [proxy/component-tests/inspection/host_names.rs](../proxy/component-tests/inspection/host_names.rs#L3) — Host-name normalization and internationalized-name tables. Evidence: Checked-in name tables and witnesses; no network.
  Exact identities: [source inventory](#witness-proxy-component-tests-inspection-host-names-rs).

### BB-40 — Credential custody at rest and in records

**What and why:** The host vault is encrypted with a generated key or an explicitly unlocked passphrase; credential events carry keyed fingerprints, not detected values; stored flows redact the gateway-injected credential header.

**Audit coverage:** Rust credential-store, credential-guard and flow-recording tests; CI.

**Conformance / action:** Component evidence; ordinary raw credentials in optional stored flows remain unredacted by design.

**Effort:** S. **Comments:** The real encrypted-file, credential-guard and flow-store fixtures directly exercise host-side custody. No separate guest run is needed for encryption, fingerprints or injected-header redaction. Guest access to the vault remains BB-09; these fixtures do not establish arbitrary stored-flow secret redaction.

**Owner / remaining work:** [#1743](https://github.com/craigbalding/safeyolo/issues/1743). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/e9d6fa08d0b69c3275d5820c53348a26fe95466e/proxy/tests/credentials.rs).

**Assurance decisions:** `credentials`, `management_evidence`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [proxy/tests/credentials.rs](../proxy/tests/credentials.rs#L29) — Host credential store files, keys and passphrase unlock. Evidence: Real encrypted store files in temporary directories.
  Exact identities: [source inventory](#witness-proxy-tests-credentials-rs).
- [proxy/component-tests/inspection/credential_detection.rs](../proxy/component-tests/inspection/credential_detection.rs#L12) — Credential rule compilation, header detection and fingerprints. Evidence: Private detector checks and opt-in Python oracle; no policy authority or network.
  Exact identities: [source inventory](#witness-proxy-component-tests-inspection-credential-detection-rs).
- [proxy/tests/credential_guard.rs](../proxy/tests/credential_guard.rs#L79) — Credential guard extraction and evidence. Evidence: Controlled requests; fingerprints checked without retained secret values.
  Exact identities: [source inventory](#witness-proxy-tests-credential-guard-rs).
- [proxy/src/http/flow_recording/tests.rs](../proxy/src/http/flow_recording/tests.rs#L25) — Stored flow recording. Evidence: Real flow store; gateway-injected header redaction.
  Exact identities: [source inventory](#witness-proxy-src-http-flow-recording-tests-rs).

### BB-41 — Network evidence limits

**What and why:** Transport observations record metadata without payloads within item and byte limits; packet capture stays bounded and a failed sink does not stop agent traffic; TLS evidence requires measured, scoped changes.

**Audit coverage:** Rust observation, packet-capture, NSM and connection-history tests; CI.

**Conformance / action:** Component witnesses directly exercise queue limits, real capture sinks and measured TLS records; no installed-guest run is claimed. Installed enablement and default-enabled settings are not separately witnessed.

**Effort:** S. **Comments:** Controlled streams, queue pressure, failed sinks and scoped TLS histories expose the stated evidence limits at their host-side owners. A guest run is not required for these deterministic failure cases. This evidence does not establish complete traffic capture or installed capture readiness.

**Owner / remaining work:** [#1743](https://github.com/craigbalding/safeyolo/issues/1743). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/e9d6fa08d0b69c3275d5820c53348a26fe95466e/proxy/src/observations/tests.rs).

**Assurance decisions:** `management_evidence`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [proxy/src/observations/tests.rs](../proxy/src/observations/tests.rs#L133) — Transport observation receivers and limits. Evidence: Controlled byte streams; payload-free records and canonical loss reporting.
  Exact identities: [source inventory](#witness-proxy-src-observations-tests-rs).
- [proxy/src/packet_capture/tests.rs](../proxy/src/packet_capture/tests.rs#L92) — Packet capture collectors and sinks. Evidence: Controlled file, pipe and socket sinks; agent traffic continues on sink failure.
  Exact identities: [source inventory](#witness-proxy-src-packet-capture-tests-rs).
- [proxy/component-tests/audit/nsm.rs](../proxy/component-tests/audit/nsm.rs#L79) — Network security monitoring records. Evidence: Schema, bounds and measured-evidence checks; no live network.
  Exact identities: [source inventory](#witness-proxy-component-tests-audit-nsm-rs).
- [proxy/src/connection_events/novelty/tests.rs](../proxy/src/connection_events/novelty/tests.rs#L48) — Connection-history and TLS fingerprint changes. Evidence: Controlled ClientHello and connection histories.
  Exact identities: [source inventory](#witness-proxy-src-connection-events-novelty-tests-rs).

### BB-42 — Advisory signals grant nothing

**What and why:** Receiving a signal does not adopt a response or change policy; only an operator-adopted response takes effect.

**Audit coverage:** Rust signal-update tests and native signal process tests; CI.

**Conformance / action:** Native process and component witnesses are sufficient for the host-owned receipt/adoption boundary; no installed-guest run is claimed.

**Effort:** S. **Comments:** The native witness uses real NATS and two owned instances to compare traffic before and after an operator-configured response applies. The component tests separately check that receipt does not adopt a response without control-adoption authority. Another guest would not change that authority decision. Managed host-list refresh remains BB-30.

**Owner / remaining work:** [#1743](https://github.com/craigbalding/safeyolo/issues/1743). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/e9d6fa08d0b69c3275d5820c53348a26fe95466e/proxy/src/signals/control_updates/tests.rs).

**Assurance decisions:** `policy_publication`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [proxy/src/signals/control_updates/tests.rs](../proxy/src/signals/control_updates/tests.rs#L115) — Signal receipt and response adoption. Evidence: Controlled signal revisions; receipt does not adopt.
  Exact identities: [source inventory](#witness-proxy-src-signals-control-updates-tests-rs).
- [proxy/tests/native_signals.rs](../proxy/tests/native_signals.rs#L283) — Native process signals with owned NATS. Evidence: Real native executable; operator approval before a response applies.
  Exact identities: [source inventory](#witness-proxy-tests-native-signals-rs).

### BB-43 — Approval does not replay

**What and why:** Approving or timing out a pending request does not resend the blocked request; the agent retries explicitly.

**Audit coverage:** Native process contract and operator CLI tests; CI.

**Conformance / action:** Native process evidence for network-egress, gateway and coding-client approvals; no installed-guest run is claimed.

**Effort:** S. **Comments:** The network approval witness observes no origin connection after approval, then exactly one connection for the explicit retry. Gateway and coding-client witnesses retain their separate cases. Approval resolution and request dispatch are host-owned; these origin observations are sufficient without another guest journey.

**Owner / remaining work:** [#1743](https://github.com/craigbalding/safeyolo/issues/1743). [Audit source / evidence context](https://github.com/craigbalding/safeyolo/blob/e9d6fa08d0b69c3275d5820c53348a26fe95466e/tests/proxy_contracts/test_codex_approval_fallback.py).

**Assurance decisions:** `external_effects`, `management_evidence`.

**Current existence:** resolved witnesses listed below; no current run inferred.

- [tests/proxy_contracts/test_codex_approval_fallback.py::test_codex_routing_wait_timeout_leaves_approval_pending_without_replay](../tests/proxy_contracts/test_codex_approval_fallback.py#L202) — Native process; Linux/macOS; host identity. Evidence: Owned HTTP origins; real native executable.
  Exact identities: [source inventory](#witness-tests-proxy-contracts-test-codex-approval-fallback-py-test-codex-routing-wait-timeout-leaves-approval-pending-without-replay).
- [proxy/tests/native_operator_cli.rs](../proxy/tests/native_operator_cli.rs#L185) — Native operator CLI approvals. Evidence: Real native executable; pending gateway approval survives restart without replay; network approval leaves the origin untouched until one explicit retry.
  Exact identities: [source inventory](#witness-proxy-tests-native-operator-cli-rs).

## Exact witness identities and maintained selection

Python identities name pytest functions/methods; a phase receipt expands parameter IDs and records each case. Cargo identities name the target and exact Rust test name. Ignore and cfg attributes remain source constraints. CI selectors describe maintained execution, not a passing receipt on every host. No hardware deployment or installed result is inferred from these files.

**Scheduled installed lanes resolved from automation:** `package`, `systrap`. Unlisted KVM/VZ venues remain with [#889](https://github.com/craigbalding/safeyolo/issues/889). A workflow selector describes intended cadence; it is not proof that a host deployment ran.

<a id="witness-host-executor-tests-unix-native-rs"></a>
### [`host-executor/tests/unix_native.rs`](../host-executor/tests/unix_native.rs)

Selection: [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native host_receiver_positive_control_waits_for_readiness -- --exact`](../host-executor/tests/unix_native.rs#L269) — `#![cfg(unix)]`
Selection: ignored by default.

- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_enrolment_runs_inspection_and_staging_and_recovers_preparation -- --exact --ignored`](../host-executor/tests/unix_native.rs#L337) — `#![cfg(unix)]`; `#[ignore = "requires a native host; Linux needs bubblewrap and an owned memory/pids delegation"]`
Selection: manual `native-authority --suite host-execution` (prepared installed executor, probe and owned service); ignored by default.

- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_catalogue_adoption_persists_and_stale_preparation_cannot_launch -- --exact --ignored`](../host-executor/tests/unix_native.rs#L1040) — `#![cfg(unix)]`; `#[ignore = "requires the existing native Unix fixture and prepared probe or C compiler"]`
- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_quiet_updates_execute_new_bytes_without_inheriting_expanded_authority -- --exact --ignored`](../host-executor/tests/unix_native.rs#L1258) — `#![cfg(unix)]`; `#[ignore = "requires the prepared native Unix fixture"]`
- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_check_serve_and_reload_share_ledger_validation -- --exact --ignored`](../host-executor/tests/unix_native.rs#L1534) — `#![cfg(unix)]`; `#[ignore = "requires the same installed native Unix fixture as the lifecycle test"]`
- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_unix_read_paths_resolve_without_sibling_contents -- --exact --ignored`](../host-executor/tests/unix_native.rs#L1615) — `#![cfg(unix)]`; `#[ignore = "requires native Unix host; prepared probe or C compiler; Linux also needs bubblewrap and delegated cgroup v2"]`
Selection: ignored by default.

- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_linux_broader_tcp_directions_and_descendants -- --exact --ignored`](../host-executor/tests/unix_native.rs#L1636) — `#![cfg(unix)]`; `#[cfg(target_os = "linux")]`; `#[ignore = "requires the native Linux fixture with bubblewrap and delegated cgroup v2"]`
- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_linux_scoped_writes_children_and_retained_partial_results -- --exact --ignored`](../host-executor/tests/unix_native.rs#L1938) — `#![cfg(unix)]`; `#[cfg(target_os = "linux")]`; `#[ignore = "requires the native Linux fixture with bubblewrap and delegated cgroup v2"]`
- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_macos_scoped_writes_and_retained_results -- --exact --ignored`](../host-executor/tests/unix_native.rs#L2042) — `#![cfg(unix)]`; `#[cfg(target_os = "macos")]`; `#[ignore = "requires native macOS Seatbelt; prepared probe or C compiler"]`
- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_macos_broader_network_directions_and_ports -- --exact --ignored`](../host-executor/tests/unix_native.rs#L2208) — `#![cfg(unix)]`; `#[cfg(target_os = "macos")]`; `#[ignore = "requires native macOS Seatbelt; prepared probe or C compiler"]`
Selection: manual `native-authority --suite host-execution` (prepared installed executor, probe and owned service); ignored by default.

- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_unix_bounds_lifecycle_reload_and_lost_reply -- --exact --ignored`](../host-executor/tests/unix_native.rs#L2521) — `#![cfg(unix)]`; `#[ignore = "requires native Unix host; prepared probe or C compiler; Linux also needs bubblewrap and delegated cgroup v2"]`
- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_storage_exhaustion_preserves_output_replay_and_restart -- --exact --ignored`](../host-executor/tests/unix_native.rs#L2740) — `#![cfg(unix)]`; `#[ignore = "requires the same installed native Unix fixture as the lifecycle test"]`
- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_user_service_profiles_and_channel_refusals -- --exact --ignored`](../host-executor/tests/unix_native.rs#L2812) — `#![cfg(unix)]`; `#[ignore = "requires SAFEYOLO_HOST_EXECUTOR_SERVICE naming an operator-prepared owned user service"]`
- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_executable_swaps_preserve_size_and_mtime_but_cannot_launch -- --exact --ignored`](../host-executor/tests/unix_native.rs#L2981) — `#![cfg(unix)]`; `#[ignore = "requires the prepared native Unix fixture"]`
- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_dependency_swaps_preserve_metadata_but_cannot_launch -- --exact --ignored`](../host-executor/tests/unix_native.rs#L3045) — `#![cfg(unix)]`; `#[ignore = "requires the prepared native Unix fixture"]`
- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_api_authentication_and_cross_principal_reads_cannot_change_authority -- --exact --ignored`](../host-executor/tests/unix_native.rs#L3170) — `#![cfg(unix)]`; `#[ignore = "requires the prepared native Unix fixture"]`
- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_adaptive_investigation_and_retained_configuration_effects -- --exact --ignored`](../host-executor/tests/unix_native.rs#L3618) — `#![cfg(unix)]`; `#[ignore = "requires the prepared native Unix fixture, installed assessor CLI and owned user service"]`
Selection: ignored by default.

- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_unix_selected_endpoint_inspection -- --exact --ignored`](../host-executor/tests/unix_native.rs#L3805) — `#![cfg(unix)]`; `#[ignore = "requires native Unix host; Linux also needs bubblewrap and delegated cgroup v2"]`
- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native installed_unix_listener_handoff_revalidates_and_retains_socket -- --exact --ignored`](../host-executor/tests/unix_native.rs#L4083) — `#![cfg(unix)]`; `#[ignore = "requires native Unix containment and the installed executor"]`

<a id="witness-host-executor-tests-unix-native-linux-lifecycle-rs"></a>
### [`host-executor/tests/unix_native/linux_lifecycle.rs`](../host-executor/tests/unix_native/linux_lifecycle.rs)

Selection: ignored by default.

- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native linux_lifecycle::installed_linux_persistent_descendants_keep_job_ownership_and_retained_files -- --exact --ignored`](../host-executor/tests/unix_native/linux_lifecycle.rs#L47) — `#![cfg(unix)]`; `#[ignore = "requires the owned native Linux bubblewrap/cgroup fixture"]`
- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native linux_lifecycle::installed_linux_host_filesystem_full_retains_partial_file_and_error_across_restart -- --exact --ignored`](../host-executor/tests/unix_native/linux_lifecycle.rs#L217) — `#![cfg(unix)]`; `#[ignore = "requires an empty owned tmpfs <=32MiB at SAFEYOLO_HOST_EXECUTOR_FULL_FILESYSTEM"]`

<a id="witness-host-executor-tests-unix-native-macos-lifecycle-rs"></a>
### [`host-executor/tests/unix_native/macos_lifecycle.rs`](../host-executor/tests/unix_native/macos_lifecycle.rs)

Selection: ignored by default.

- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native macos_lifecycle::installed_macos_descendants_keep_ownership_through_session_changes_and_restart -- --exact --ignored`](../host-executor/tests/unix_native/macos_lifecycle.rs#L57) — `#![cfg(target_os = "macos")]`; `#![cfg(unix)]`; `#[ignore = "requires the owned native macOS launchd/Seatbelt fixture"]`
- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native macos_lifecycle::installed_macos_host_filesystem_full_preserves_partial_results_and_authorised_recovery -- --exact --ignored`](../host-executor/tests/unix_native/macos_lifecycle.rs#L242) — `#![cfg(target_os = "macos")]`; `#![cfg(unix)]`; `#[ignore = "requires an empty owned HFS disk image <=32MiB at SAFEYOLO_HOST_EXECUTOR_FULL_FILESYSTEM"]`

<a id="witness-host-executor-tests-unix-native-delegated-forwarding-rs"></a>
### [`host-executor/tests/unix_native/delegated_forwarding.rs`](../host-executor/tests/unix_native/delegated_forwarding.rs)

Selection: ignored by default.

- [`cargo test --manifest-path host-executor/Cargo.toml --test unix_native delegated_forwarding::installed_delegated_lifecycle_and_retained_forwarding -- --exact --ignored`](../host-executor/tests/unix_native/delegated_forwarding.rs#L215) — `#![cfg(unix)]`; `#[ignore = "requires owned forwarding user service, native fixture and installed assessor; see host-execution-contract"]`

<a id="witness-proxy-tests-host-execution-rs"></a>
### [`proxy/tests/host_execution.rs`](../proxy/tests/host_execution.rs)

Selection: manual native phase `host-execution` (named execution receipt; ignored cases remain incomplete); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.inspection_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.audit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.archive_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.boot_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.flow_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.trace_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.client_tests == 'true' && needs.native-changes.outputs.coord_tests != 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.operator_cli_component_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_unit_tests == 'true' && needs.native-changes.outputs.coord != 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution durable_admission_replay_restart_and_uncertain_process_reservation -- --exact`](../proxy/tests/host_execution.rs#L175)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution durable_cancellation_output_limits_ownership_and_fresh_authority -- --exact`](../proxy/tests/host_execution.rs#L263)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution durable_ledger_lock_target_and_capacity_refusals_leave_no_admission -- --exact`](../proxy/tests/host_execution.rs#L383)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution durable_ledger_refuses_links_and_public_files -- --exact`](../proxy/tests/host_execution.rs#L413)
Selection: child helper: Executed by durable_process_failure_after_committed_admission with its private child environment; no separate phase obligation..

- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution durable_crash_child -- --exact --ignored`](../proxy/tests/host_execution.rs#L431) — `#[ignore = "child process for durable_process_failure_after_committed_admission"]`
Selection: manual native phase `host-execution` (named execution receipt; ignored cases remain incomplete); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.inspection_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.audit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.archive_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.boot_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.flow_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.trace_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.client_tests == 'true' && needs.native-changes.outputs.coord_tests != 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.operator_cli_component_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_unit_tests == 'true' && needs.native-changes.outputs.coord != 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution durable_process_failure_after_committed_admission -- --exact`](../proxy/tests/host_execution.rs#L456)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution durable_storage_failure_rolls_back_call_and_replay_reservations -- --exact`](../proxy/tests/host_execution.rs#L478)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution durable_mutation_capacity_preserves_one_cancellation_per_active_job -- --exact`](../proxy/tests/host_execution.rs#L512)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution durable_uncertain_concurrency_survives_a_new_grant_revision -- --exact`](../proxy/tests/host_execution.rs#L602)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution shared_negative_fixtures_cross_authenticated_validation -- --exact`](../proxy/tests/host_execution.rs#L657)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution signatures_rotation_expiry_and_fresh_authority_are_independent -- --exact`](../proxy/tests/host_execution.rs#L680)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution membership_scope_defaults_and_proposal_inputs_do_not_confer_authority -- --exact`](../proxy/tests/host_execution.rs#L793)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution one_package_binds_native_gateway_material_and_target_scope -- --exact`](../proxy/tests/host_execution.rs#L940)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution generated_gateway_contract_requires_bound_resource_and_exact_operation_payload -- --exact`](../proxy/tests/host_execution.rs#L988)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution invocation_cannot_replace_definitions_or_add_an_executable -- --exact`](../proxy/tests/host_execution.rs#L1039)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution same_authenticated_http_protocol_on_standalone_and_safeyolo_targets -- --exact`](../proxy/tests/host_execution.rs#L1326)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution issuer_namespaces_job_disclosure_and_terminal_states_are_explicit -- --exact`](../proxy/tests/host_execution.rs#L1519)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution command_words_preserve_fixed_implementation_and_never_evaluate_shell_text -- --exact`](../proxy/tests/host_execution.rs#L1644)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution local_action_ceiling_and_content_revisions_cannot_be_bypassed_by_labels -- --exact`](../proxy/tests/host_execution.rs#L1688)
- [`cargo test --manifest-path proxy/Cargo.toml --test host_execution stale_preparation_refreshes_through_real_discovery_proposal_and_ledger_without_invoking -- --exact`](../proxy/tests/host_execution.rs#L1740)

<a id="witness-proxy-src-policy-adoption-tests-rs"></a>
### [`proxy/src/policy_adoption_tests.rs`](../proxy/src/policy_adoption_tests.rs)

Selection: [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy_adoption_tests::catalogue_discovery_uses_actual_bytes_and_activates_coherent_gateway_definitions -- --exact`](../proxy/src/policy_adoption_tests.rs#L20)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy_adoption_tests::adoption_save_failure_preserves_saved_and_active_policy -- --exact`](../proxy/src/policy_adoption_tests.rs#L287)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy_adoption_tests::adoption_receipt_failure_rolls_back_actual_saved_and_active_policy -- --exact`](../proxy/src/policy_adoption_tests.rs#L335)

<a id="witness-proxy-src-host-execution-gateway-tests-rs"></a>
### [`proxy/src/host_execution/gateway/tests.rs`](../proxy/src/host_execution/gateway/tests.rs)

Selection: manual native phase `host-execution` (named execution receipt; ignored cases remain incomplete); [gateway-tests](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.gateway_tests == 'true'`); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::first_host_binding_builds_a_policy_without_precreated_tables -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L433)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::first_trust_preparation_retains_one_private_key_and_original_public_request -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L628)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::resumed_task_uses_only_the_exact_adopted_document -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L708)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::covered_resume_survives_issuer_restart_and_observed_run_change_with_current_gates -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L799)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::host_task_credential_owner_refresh_preserves_receipts_and_current_gates -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L931)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::unavailable_adoption_points_to_its_original_result_instead_of_a_job -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L1186)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::file_replies_bind_the_job_path_range_and_observed_revision -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L1225) — `#[cfg(target_os = "linux")]`
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::package_mismatch_discovery_reports_revisions_without_a_possible_job -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L1286) — `#[cfg(target_os = "linux")]`
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::lost_cancel_reply_retains_the_original_job_for_inspection -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L1312) — `#[cfg(target_os = "linux")]`
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::adaptive_operations_and_lost_reply_use_real_target_receipts_without_duplicate_dispatch -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L1338) — `#[cfg(target_os = "linux")]`
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::native_scopes_defaults_current_policy_and_cross_agent_objects_are_enforced -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L1416) — `#[cfg(target_os = "linux")]`
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::private_reconsideration_and_explicit_exact_escalation_reuse_the_approval_owner -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L1593) — `#[cfg(target_os = "linux")]`
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::revocation_task_switch_and_target_revision_changes_preserve_retained_jobs -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L1689) — `#[cfg(target_os = "linux")]`
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::an_allowed_host_route_still_requires_its_adopted_check_evidence -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L1753)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::agent_input_cannot_substitute_authority_or_enrol_issuers_and_definitions -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L1806)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::completed_task_action_checks_allow_new_operations_and_retain_refusals -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L1864)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::task_action_check_binds_canonical_task_and_bounds_unavailable_reconsideration -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L1942)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::https_target_identity_precedes_signed_dispatch_and_keeps_native_receipts -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L2026)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::shared_review_assesses_unannotated_native_authority_without_dispatch -- --exact`](../proxy/src/host_execution/gateway/tests.rs#L2103)

<a id="witness-proxy-src-host-execution-gateway-task-action-tests-rs"></a>
### [`proxy/src/host_execution/gateway/task_action_tests.rs`](../proxy/src/host_execution/gateway/task_action_tests.rs)

Selection: manual native phase `host-execution` (named execution receipt; ignored cases remain incomplete); [gateway-tests](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.gateway_tests == 'true'`); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::configured_task_action::task_action_history_filters_before_selecting_the_bounded_tail -- --exact`](../proxy/src/host_execution/gateway/task_action_tests.rs#L89)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::configured_task_action::large_task_action_history_respects_the_adopted_input_limit -- --exact`](../proxy/src/host_execution/gateway/task_action_tests.rs#L161)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::configured_task_action::task_action_racing_reservations_invalidate_an_inflight_model_reply -- --exact`](../proxy/src/host_execution/gateway/task_action_tests.rs#L231)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::configured_task_action::task_action_retains_the_latest_sixteen_for_the_exact_run_and_omits_the_current_request -- --exact`](../proxy/src/host_execution/gateway/task_action_tests.rs#L273)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::configured_task_action::configured_task_action_dispatches_adaptive_operations_and_retains_refusals -- --exact`](../proxy/src/host_execution/gateway/task_action_tests.rs#L307)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib host_execution::gateway::tests::configured_task_action::configured_task_action_rejects_prior_findings_and_required_check_bypass -- --exact`](../proxy/src/host_execution/gateway/task_action_tests.rs#L386)

<a id="witness-tests-proxy-contracts-test-local-api-authorization-py"></a>
### [`tests/proxy_contracts/test_local_api_authorization.py`](../tests/proxy_contracts/test_local_api_authorization.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_local_api_authorization.py::test_reserved_routes_stay_local_when_agent_api_unavailable`](../tests/proxy_contracts/test_local_api_authorization.py#L18)
- [`tests/proxy_contracts/test_local_api_authorization.py::test_agent_cannot_reach_operator_listener_through_proxy`](../tests/proxy_contracts/test_local_api_authorization.py#L64)
- [`tests/proxy_contracts/test_local_api_authorization.py::test_shared_bearer_does_not_grant_other_agents_state`](../tests/proxy_contracts/test_local_api_authorization.py#L127)
- [`tests/proxy_contracts/test_local_api_authorization.py::test_flow_post_rejects_non_object_json_without_effect`](../tests/proxy_contracts/test_local_api_authorization.py#L241)
- [`tests/proxy_contracts/test_local_api_authorization.py::test_invalid_policy_startup_refuses_and_reload_keeps_denial`](../tests/proxy_contracts/test_local_api_authorization.py#L321)

<a id="witness-tests-proxy-contracts-test-agent-api-contract-py"></a>
### [`tests/proxy_contracts/test_agent_api_contract.py`](../tests/proxy_contracts/test_agent_api_contract.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_agent_api_contract.py::test_agent_api_authentication`](../tests/proxy_contracts/test_agent_api_contract.py#L82)
- [`tests/proxy_contracts/test_agent_api_contract.py::test_agent_api_method_checks_precede_authentication`](../tests/proxy_contracts/test_agent_api_contract.py#L88)
- [`tests/proxy_contracts/test_agent_api_contract.py::test_agent_api_path_and_host_routing`](../tests/proxy_contracts/test_agent_api_contract.py#L102)
- [`tests/proxy_contracts/test_agent_api_contract.py::test_agent_api_trailing_dot_alias_remains_local`](../tests/proxy_contracts/test_agent_api_contract.py#L114)
- [`tests/proxy_contracts/test_agent_api_contract.py::test_agent_api_token_file_rotation_is_immediate`](../tests/proxy_contracts/test_agent_api_contract.py#L125)
- [`tests/proxy_contracts/test_agent_api_contract.py::test_agent_api_lookup_parameters`](../tests/proxy_contracts/test_agent_api_contract.py#L156)
- [`tests/proxy_contracts/test_agent_api_contract.py::test_agent_api_lookup_uses_trusted_identity_without_spending_budget`](../tests/proxy_contracts/test_agent_api_contract.py#L161)
- [`tests/proxy_contracts/test_agent_api_contract.py::test_agent_api_reserved_connect_cannot_open_a_tunnel`](../tests/proxy_contracts/test_agent_api_contract.py#L227)
- [`tests/proxy_contracts/test_agent_api_contract.py::test_agent_api_token_file_errors_remain_local`](../tests/proxy_contracts/test_agent_api_contract.py#L243)
- [`tests/proxy_contracts/test_agent_api_contract.py::test_agent_api_duplicate_authorization_uses_combined_value`](../tests/proxy_contracts/test_agent_api_contract.py#L261)
- [`tests/proxy_contracts/test_agent_api_contract.py::test_agent_api_lookup_uses_last_valid_policy_reload`](../tests/proxy_contracts/test_agent_api_contract.py#L266)
- [`tests/proxy_contracts/test_agent_api_contract.py::test_agent_api_response_survives_canonical_worker_write_failure`](../tests/proxy_contracts/test_agent_api_contract.py#L281)

<a id="witness-tests-proxy-contracts-test-agent-egress-scope-py"></a>
### [`tests/proxy_contracts/test_agent_egress_scope.py`](../tests/proxy_contracts/test_agent_egress_scope.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_agent_egress_scope.py::test_agent_and_destination_precedence_on_concurrent_reused_connections`](../tests/proxy_contracts/test_agent_egress_scope.py#L76)
- [`tests/proxy_contracts/test_agent_egress_scope.py::test_permitted_local_endpoint_overrides_host_prompt`](../tests/proxy_contracts/test_agent_egress_scope.py#L204)
- [`tests/proxy_contracts/test_agent_egress_scope.py::test_agent_default_deny_overrides_global_exact_allow`](../tests/proxy_contracts/test_agent_egress_scope.py#L268)
- [`tests/proxy_contracts/test_agent_egress_scope.py::test_forged_body_agent_cannot_cross_uds_listener`](../tests/proxy_contracts/test_agent_egress_scope.py#L293)

<a id="witness-tests-proxy-contracts-test-agent-api-test-context-py"></a>
### [`tests/proxy_contracts/test_agent_api_test_context.py`](../tests/proxy_contracts/test_agent_api_test_context.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_agent_api_test_context.py::test_native_declaration_api_identity_lifecycle_and_early_body_checks`](../tests/proxy_contracts/test_agent_api_test_context.py#L175)
- [`tests/proxy_contracts/test_agent_api_test_context.py::test_native_declaration_api_byte_bodies_and_failed_mutation_retention`](../tests/proxy_contracts/test_agent_api_test_context.py#L220)
- [`tests/proxy_contracts/test_agent_api_test_context.py::test_native_declaration_api_reload_uses_current_ttl_and_retains_old_records`](../tests/proxy_contracts/test_agent_api_test_context.py#L251)

<a id="witness-tests-proxy-contracts-test-native-network-policy-py"></a>
### [`tests/proxy_contracts/test_native_network_policy.py`](../tests/proxy_contracts/test_native_network_policy.py)

Selection: phase `proxy` (host); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_matching_tests == 'true' && needs.native-changes.outputs.project != 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [project-contracts](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.project == 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_matching_tests == 'true')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_two_agent_http_and_forged_identity`](../tests/proxy_contracts/test_native_network_policy.py#L191)
- [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_runtime_guard_modes`](../tests/proxy_contracts/test_native_network_policy.py#L232)
- [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_scoped_bypass_and_required_addon`](../tests/proxy_contracts/test_native_network_policy.py#L249)
- [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_homoglyph_checks_the_source_matching_host`](../tests/proxy_contracts/test_native_network_policy.py#L271)
- [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_homoglyph_authority_forms`](../tests/proxy_contracts/test_native_network_policy.py#L296)
- [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_malformed_ace_inspection_modes`](../tests/proxy_contracts/test_native_network_policy.py#L339)
- [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_raw_decodable_mixed_script_ace`](../tests/proxy_contracts/test_native_network_policy.py#L386)
- [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_raw_utf8_origin_host`](../tests/proxy_contracts/test_native_network_policy.py#L424)
- [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_budget_is_shared_and_survives_reload`](../tests/proxy_contracts/test_native_network_policy.py#L476)
- [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_failed_reload_retains_scoped_decisions`](../tests/proxy_contracts/test_native_network_policy.py#L510)
- [`tests/proxy_contracts/test_native_network_policy.py::test_native_invalid_configuration_reload_keeps_policy`](../tests/proxy_contracts/test_native_network_policy.py#L611)
- [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_connect_and_inner_https_have_separate_decisions`](../tests/proxy_contracts/test_native_network_policy.py#L688)

<a id="witness-tests-proxy-contracts-test-agent-api-policy-py"></a>
### [`tests/proxy_contracts/test_agent_api_policy.py`](../tests/proxy_contracts/test_agent_api_policy.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_agent_api_policy.py::test_agent_api_policy_canonical_baseline_is_shared`](../tests/proxy_contracts/test_agent_api_policy.py#L121)
- [`tests/proxy_contracts/test_agent_api_policy.py::test_agent_api_policy_read_uses_last_valid_reload`](../tests/proxy_contracts/test_agent_api_policy.py#L137)
- [`tests/proxy_contracts/test_agent_api_policy.py::test_agent_api_policy_requires_the_shared_token`](../tests/proxy_contracts/test_agent_api_policy.py#L157)
- [`tests/proxy_contracts/test_agent_api_policy.py::test_agent_api_policy_gateway_tokens_stay_with_the_caller_across_reload`](../tests/proxy_contracts/test_agent_api_policy.py#L204)

<a id="witness-tests-proxy-contracts-test-agent-api-policy-yaml-py"></a>
### [`tests/proxy_contracts/test_agent_api_policy_yaml.py`](../tests/proxy_contracts/test_agent_api_policy_yaml.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_agent_api_policy_yaml.py::test_agent_api_yaml_temporal_values_preserve_source_types`](../tests/proxy_contracts/test_agent_api_policy_yaml.py#L51)
- [`tests/proxy_contracts/test_agent_api_policy_yaml.py::test_agent_api_yaml_serialization_failure_keeps_loaded_enforcement`](../tests/proxy_contracts/test_agent_api_policy_yaml.py#L98)

<a id="witness-tests-proxy-contracts-test-policy-authoring-py"></a>
### [`tests/proxy_contracts/test_policy_authoring.py`](../tests/proxy_contracts/test_policy_authoring.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_policy_authoring.py::test_author_preserves_inline_identity_controls_and_rejects_changed_owned_blocks`](../tests/proxy_contracts/test_policy_authoring.py#L93)
- [`tests/proxy_contracts/test_policy_authoring.py::test_generator_keeps_nondefault_policy_paths_and_sources_private`](../tests/proxy_contracts/test_policy_authoring.py#L122)
Selection: phase `proxy` (host); phase `policy-recipe` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_policy_authoring.py::test_installed_authoring_feed_rdap_preview_activation_and_adverse_cases`](../tests/proxy_contracts/test_policy_authoring.py#L225)
Selection: optional: select `SAFEYOLO_REAL_RESEARCH` = `1` (explicit bounded real provider/research run); phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_policy_authoring.py::test_installed_real_provider_and_research_run`](../tests/proxy_contracts/test_policy_authoring.py#L326)

<a id="witness-tests-proxy-contracts-test-native-policy-cli-py"></a>
### [`tests/proxy_contracts/test_native_policy_cli.py`](../tests/proxy_contracts/test_native_policy_cli.py)

Selection: phase `proxy` (host); phase `policy-recipe` (host); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_matching_tests == 'true' && needs.native-changes.outputs.project != 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [project-contracts](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.project == 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_matching_tests == 'true')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.installed_package.outcome == 'success'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_policy_cli.py::test_candidate_evaluation_reports_actions_without_destination_contact`](../tests/proxy_contracts/test_native_policy_cli.py#L54)
Selection: phase `proxy` (host); phase `policy-recipe` (host); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.installed_package.outcome == 'success'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_policy_cli.py::test_candidate_evaluation_preserves_captured_scores`](../tests/proxy_contracts/test_native_policy_cli.py#L129)
Selection: phase `proxy` (host); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.installed_package.outcome == 'success'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_policy_cli.py::test_candidate_evaluation_uses_time_after_all_evidence_reads`](../tests/proxy_contracts/test_native_policy_cli.py#L223)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_stop_cleanup_accepts_inactive_native_process_record`](../tests/proxy_contracts/test_native_policy_cli.py#L571)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_check_show_apply_and_scoped_enforcement`](../tests/proxy_contracts/test_native_policy_cli.py#L624)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_lab_stages_skills_without_the_optional_python_checker`](../tests/proxy_contracts/test_native_policy_cli.py#L674)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_fixture_removes_executables_after_startup_failure`](../tests/proxy_contracts/test_native_policy_cli.py#L724)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_credential_approval_keeps_destination_scope`](../tests/proxy_contracts/test_native_policy_cli.py#L794)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_custom_credential_negative_controls`](../tests/proxy_contracts/test_native_policy_cli.py#L862)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_unknown_bearers_keep_policy_approval_reload_and_audit`](../tests/proxy_contracts/test_native_policy_cli.py#L895)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_unknown_bearer_websocket_requires_exact_approval`](../tests/proxy_contracts/test_native_policy_cli.py#L1057)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_rejected_apply_preserves_allowed_denied_saved_live_and_recovers`](../tests/proxy_contracts/test_native_policy_cli.py#L1128)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_failed_activation_retains_live_generation_when_saved_policy_differs`](../tests/proxy_contracts/test_native_policy_cli.py#L1182)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_apply_with_service_store_uses_existing_transaction_without_deadlock`](../tests/proxy_contracts/test_native_policy_cli.py#L1226)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_new_service_capability_is_loaded_before_its_policy_is_applied`](../tests/proxy_contracts/test_native_policy_cli.py#L1254)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_apply_keeps_checked_list_file_scope_when_saved_under_another_root`](../tests/proxy_contracts/test_native_policy_cli.py#L1311)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_show_distinguishes_saved_list_inputs_from_active_compiled_scope`](../tests/proxy_contracts/test_native_policy_cli.py#L1331)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_native_check_rejects_replaced_policy_fields`](../tests/proxy_contracts/test_native_policy_cli.py#L1376)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_config_help_and_named_diagnostics`](../tests/proxy_contracts/test_native_policy_cli.py#L1391)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_native_listener_update_preserves_other_toml_settings`](../tests/proxy_contracts/test_native_policy_cli.py#L1425)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_unlisted_destination_effects`](../tests/proxy_contracts/test_native_policy_cli.py#L1503)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_agent_override_precedence`](../tests/proxy_contracts/test_native_policy_cli.py#L1517)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_policy_overrides_coexist_with_degraded_host_identity_and_attachment`](../tests/proxy_contracts/test_native_policy_cli.py#L1543)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_exact_host_precedes_wildcard`](../tests/proxy_contracts/test_native_policy_cli.py#L1612)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_port_precedence_and_other_port_fallthrough`](../tests/proxy_contracts/test_native_policy_cli.py#L1622)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_named_list_and_advanced_method_path`](../tests/proxy_contracts/test_native_policy_cli.py#L1631)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_small_request_budget_scope`](../tests/proxy_contracts/test_native_policy_cli.py#L1656)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_connect_budget_leaves_inner_request_budget_unspent`](../tests/proxy_contracts/test_native_policy_cli.py#L1671)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_scanner_block_warn_and_host_exception`](../tests/proxy_contracts/test_native_policy_cli.py#L1707)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_expiring_host_entry_observes_reload_boundary`](../tests/proxy_contracts/test_native_policy_cli.py#L1734)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_configured_circuit_threshold_reset_recovery`](../tests/proxy_contracts/test_native_policy_cli.py#L1751)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_context_formatter_atomic_watched_file`](../tests/proxy_contracts/test_native_policy_cli.py#L1775)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_context_invalid_input_keeps_previous_file`](../tests/proxy_contracts/test_native_policy_cli.py#L1817)
- [`tests/proxy_contracts/test_native_policy_cli.py::test_installed_context_declare_injection_expiry_clear_and_evidence`](../tests/proxy_contracts/test_native_policy_cli.py#L1833)

<a id="witness-tests-proxy-contracts-test-service-effect-assessment-py"></a>
### [`tests/proxy_contracts/test_service_effect_assessment.py`](../tests/proxy_contracts/test_service_effect_assessment.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_service_effect_assessment.py::test_host_assessment_cli_reports_full_proposal_current_ceiling_and_unavailable_authority`](../tests/proxy_contracts/test_service_effect_assessment.py#L36)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_host_package_guidance_is_shared_by_challenge_private_and_operator_review`](../tests/proxy_contracts/test_service_effect_assessment.py#L95)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_normal_approval_interfaces_retain_canonical_effects_guidance_and_outcome`](../tests/proxy_contracts/test_service_effect_assessment.py#L171)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_combined_authority_is_prepared_before_operator_work_and_shared_by_approval`](../tests/proxy_contracts/test_service_effect_assessment.py#L269)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_policy_changes_expose_recomputed_assessment_and_supersede_old_consent`](../tests/proxy_contracts/test_service_effect_assessment.py#L306)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_alternative_recipe_needs_access_and_effect_denial_applies_to_other_endpoint`](../tests/proxy_contracts/test_service_effect_assessment.py#L326)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_prohibited_edit_does_not_deny_independent_inspection_or_recipe`](../tests/proxy_contracts/test_service_effect_assessment.py#L354)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_new_temporary_route_authority_invalidates_a_pending_assessment`](../tests/proxy_contracts/test_service_effect_assessment.py#L384)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_removed_temporary_execution_access_is_reassessed_without_asserting_upstream_state`](../tests/proxy_contracts/test_service_effect_assessment.py#L399)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_definition_changes_are_recomputed_before_approval`](../tests/proxy_contracts/test_service_effect_assessment.py#L420)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_unbounded_execution_scope_includes_the_job_except_where_policy_denies_it`](../tests/proxy_contracts/test_service_effect_assessment.py#L436)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_known_candidate_scope_establishes_overlap_through_native_selectors`](../tests/proxy_contracts/test_service_effect_assessment.py#L446)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_unresolved_alias_overlap_does_not_invent_an_effect_prohibition`](../tests/proxy_contracts/test_service_effect_assessment.py#L454)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_risk_only_grant_does_not_add_modeled_route_admission_authority`](../tests/proxy_contracts/test_service_effect_assessment.py#L466)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_actual_contract_binding_projects_enforced_cosmetic_constraints`](../tests/proxy_contracts/test_service_effect_assessment.py#L478)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_recipe_with_unspecified_binding_reports_the_prerequisite_and_full_effects`](../tests/proxy_contracts/test_service_effect_assessment.py#L508)
- [`tests/proxy_contracts/test_service_effect_assessment.py::test_existing_risk_approval_consumes_the_same_temporary_combined_authority`](../tests/proxy_contracts/test_service_effect_assessment.py#L524)

<a id="witness-tests-proxy-contracts-test-project-adoption-py"></a>
### [`tests/proxy_contracts/test_project_adoption.py`](../tests/proxy_contracts/test_project_adoption.py)

Selection: phase `proxy` (host); [project-contracts](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.project == 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.project_tests == 'true')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.project_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_project_adoption.py::test_scoped_adoption_retains_same_candidate_bindings_and_full_inherited_authority`](../tests/proxy_contracts/test_project_adoption.py#L76)
- [`tests/proxy_contracts/test_project_adoption.py::test_denial_changes_need_operator_owner_and_instance_scope_is_explicit`](../tests/proxy_contracts/test_project_adoption.py#L123)
- [`tests/proxy_contracts/test_project_adoption.py::test_stale_base_and_changed_local_selection_cannot_retarget_review`](../tests/proxy_contracts/test_project_adoption.py#L144)
- [`tests/proxy_contracts/test_project_adoption.py::test_new_service_uses_existing_owner_and_same_name_substitution_is_stale`](../tests/proxy_contracts/test_project_adoption.py#L160)
- [`tests/proxy_contracts/test_project_adoption.py::test_lost_reply_reads_original_receipt_and_interrupted_owner_never_replays`](../tests/proxy_contracts/test_project_adoption.py#L202)
- [`tests/proxy_contracts/test_project_adoption.py::test_terminal_review_has_selected_scope_full_diff_and_no_permission_prompt`](../tests/proxy_contracts/test_project_adoption.py#L240)
- [`tests/proxy_contracts/test_project_adoption.py::test_host_secrets_and_later_list_data_remain_with_their_owners`](../tests/proxy_contracts/test_project_adoption.py#L251)
- [`tests/proxy_contracts/test_project_adoption.py::test_receipt_failure_rolls_back_policy_and_preserves_prior_dependency_adoption`](../tests/proxy_contracts/test_project_adoption.py#L275)
- [`tests/proxy_contracts/test_project_adoption.py::test_selected_controls_survive_the_ordinary_pending_snapshot_deadline`](../tests/proxy_contracts/test_project_adoption.py#L302)
- [`tests/proxy_contracts/test_project_adoption.py::test_material_saved_deployment_change_is_stale_before_policy_activation`](../tests/proxy_contracts/test_project_adoption.py#L320)
- [`tests/proxy_contracts/test_project_adoption.py::test_local_service_and_credential_choices_bind_the_actual_selected_definition`](../tests/proxy_contracts/test_project_adoption.py#L331)
- [`tests/proxy_contracts/test_project_adoption.py::test_same_name_service_preview_exposes_shared_consumers_before_owner_adoption`](../tests/proxy_contracts/test_project_adoption.py#L355)
- [`tests/proxy_contracts/test_project_adoption.py::test_resolved_alias_requirements_coalesce_or_refuse_before_approval`](../tests/proxy_contracts/test_project_adoption.py#L380)

<a id="witness-tests-proxy-contracts-test-gateway-redirect-py"></a>
### [`tests/proxy_contracts/test_gateway_redirect.py`](../tests/proxy_contracts/test_gateway_redirect.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_gateway_redirect.py::test_client_followed_gateway_redirect_keeps_vault_credential_at_owned_origin`](../tests/proxy_contracts/test_gateway_redirect.py#L193)
- [`tests/proxy_contracts/test_gateway_redirect.py::test_client_that_reapplies_gateway_token_on_redirect_cannot_reach_new_authority`](../tests/proxy_contracts/test_gateway_redirect.py#L342)

<a id="witness-tests-proxy-contracts-test-coding-client-auth-py"></a>
### [`tests/proxy_contracts/test_coding_client_auth.py`](../tests/proxy_contracts/test_coding_client_auth.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_coding_client_auth.py::test_guided_owners_preserve_custody_denies_and_separate_readiness`](../tests/proxy_contracts/test_coding_client_auth.py#L90)

<a id="witness-tests-proxy-contracts-test-native-credentials-cli-py"></a>
### [`tests/proxy_contracts/test_native_credentials_cli.py`](../tests/proxy_contracts/test_native_credentials_cli.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_credentials_cli.py::test_surfaces_tolerates_atomic_snapshot_rename`](../tests/proxy_contracts/test_native_credentials_cli.py#L135)
- [`tests/proxy_contracts/test_native_credentials_cli.py::test_surfaces_detects_credentials_in_present_files`](../tests/proxy_contracts/test_native_credentials_cli.py#L158)
- [`tests/proxy_contracts/test_native_credentials_cli.py::test_surfaces_propagates_other_read_errors`](../tests/proxy_contracts/test_native_credentials_cli.py#L167)
- [`tests/proxy_contracts/test_native_credentials_cli.py::test_installed_local_first_restart_scope_revocation_removal`](../tests/proxy_contracts/test_native_credentials_cli.py#L211)
- [`tests/proxy_contracts/test_native_credentials_cli.py::test_installed_provider_order_failures_local_control_and_no_persistence`](../tests/proxy_contracts/test_native_credentials_cli.py#L249)
- [`tests/proxy_contracts/test_native_credentials_cli.py::test_installed_catalogue_override_activation_and_malformed_preservation`](../tests/proxy_contracts/test_native_credentials_cli.py#L294)
- [`tests/proxy_contracts/test_native_credentials_cli.py::test_installed_credential_free_service_requires_no_store_or_provider`](../tests/proxy_contracts/test_native_credentials_cli.py#L333)
- [`tests/proxy_contracts/test_native_credentials_cli.py::test_endpoint_authorization_preserves_agent_scope_and_restart`](../tests/proxy_contracts/test_native_credentials_cli.py#L354)
- [`tests/proxy_contracts/test_native_credentials_cli.py::test_installed_binding_does_not_replace_service_or_risk_approval`](../tests/proxy_contracts/test_native_credentials_cli.py#L420)
- [`tests/proxy_contracts/test_native_credentials_cli.py::test_installed_credential_policy_approval_uses_existing_native_operation`](../tests/proxy_contracts/test_native_credentials_cli.py#L464)
- [`tests/proxy_contracts/test_native_credentials_cli.py::test_installed_direct_credential_approval_activates_next_connection`](../tests/proxy_contracts/test_native_credentials_cli.py#L494)
- [`tests/proxy_contracts/test_native_credentials_cli.py::test_installed_direct_credential_activation_failure_is_visible`](../tests/proxy_contracts/test_native_credentials_cli.py#L499)
- [`tests/proxy_contracts/test_native_credentials_cli.py::test_init_and_read_only_commands_defer_storage_until_a_valid_secret_write`](../tests/proxy_contracts/test_native_credentials_cli.py#L593)
- [`tests/proxy_contracts/test_native_credentials_cli.py::test_first_storage_choice_and_hidden_passphrase_input`](../tests/proxy_contracts/test_native_credentials_cli.py#L641)
- [`tests/proxy_contracts/test_native_credentials_cli.py::test_explicit_storage_initialization_preserves_credentials_and_requires_a_scripted_choice`](../tests/proxy_contracts/test_native_credentials_cli.py#L699)

<a id="witness-tests-proxy-contracts-test-native-onepassword-cli-py"></a>
### [`tests/proxy_contracts/test_native_onepassword_cli.py`](../tests/proxy_contracts/test_native_onepassword_cli.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_onepassword_cli.py::test_real_onepassword_resolves_only_after_host_approval`](../tests/proxy_contracts/test_native_onepassword_cli.py#L39)

<a id="witness-tests-proxy-contracts-test-codex-approval-fallback-py"></a>
### [`tests/proxy_contracts/test_codex_approval_fallback.py`](../tests/proxy_contracts/test_codex_approval_fallback.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_codex_approval_fallback.py::test_codex_routing_continues_after_explicit_approval`](../tests/proxy_contracts/test_codex_approval_fallback.py#L131)
- [`tests/proxy_contracts/test_codex_approval_fallback.py::test_codex_routing_wait_keeps_refusal_and_cancellation`](../tests/proxy_contracts/test_codex_approval_fallback.py#L165)
- [`tests/proxy_contracts/test_codex_approval_fallback.py::test_codex_routing_wait_timeout_leaves_approval_pending_without_replay`](../tests/proxy_contracts/test_codex_approval_fallback.py#L202)
- [`tests/proxy_contracts/test_codex_approval_fallback.py::test_codex_routing_waits_for_active_approval_after_saved_receipt`](../tests/proxy_contracts/test_codex_approval_fallback.py#L245)
- [`tests/proxy_contracts/test_codex_approval_fallback.py::test_codex_fallback_approves_each_replacement_at_one_destination`](../tests/proxy_contracts/test_codex_approval_fallback.py#L293)

<a id="witness-tests-proxy-contracts-test-gateway-scope-py"></a>
### [`tests/proxy_contracts/test_gateway_scope.py`](../tests/proxy_contracts/test_gateway_scope.py)

Selection: phase `proxy` (host); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_matching_tests == 'true' && needs.native-changes.outputs.project != 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [project-contracts](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.project == 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_matching_tests == 'true')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_gateway_scope.py::test_default_catalogue_credentials_reach_only_their_provider`](../tests/proxy_contracts/test_gateway_scope.py#L83)
- [`tests/proxy_contracts/test_gateway_scope.py::test_installed_access_flow_probes_use_real_native_owner_scoping`](../tests/proxy_contracts/test_gateway_scope.py#L135)
- [`tests/proxy_contracts/test_gateway_scope.py::test_gateway_control_routes_reject_invalid_bodies_before_effects`](../tests/proxy_contracts/test_gateway_scope.py#L237)
- [`tests/proxy_contracts/test_gateway_scope.py::test_running_gateway_scope_blocks_unbound_requests_before_origin`](../tests/proxy_contracts/test_gateway_scope.py#L385)
- [`tests/proxy_contracts/test_gateway_scope.py::test_running_gateway_plain_http_injection_setting`](../tests/proxy_contracts/test_gateway_scope.py#L490)
- [`tests/proxy_contracts/test_gateway_scope.py::test_gateway_credential_guard_keeps_direct_secrets_at_owned_origin`](../tests/proxy_contracts/test_gateway_scope.py#L537)
- [`tests/proxy_contracts/test_gateway_scope.py::test_gateway_capture_keeps_owned_evidence_scoped_and_redacted`](../tests/proxy_contracts/test_gateway_scope.py#L630)

<a id="witness-tests-proxy-contracts-test-gateway-risk-approval-py"></a>
### [`tests/proxy_contracts/test_gateway_risk_approval.py`](../tests/proxy_contracts/test_gateway_risk_approval.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_gateway_risk_approval.py::test_running_gateway_prompt_requires_audit_append`](../tests/proxy_contracts/test_gateway_risk_approval.py#L224)
- [`tests/proxy_contracts/test_gateway_risk_approval.py::test_running_gateway_risk_approval_and_once_grant`](../tests/proxy_contracts/test_gateway_risk_approval.py#L311)
- [`tests/proxy_contracts/test_gateway_risk_approval.py::test_running_gateway_session_grant_revocation`](../tests/proxy_contracts/test_gateway_risk_approval.py#L435)

<a id="witness-tests-proxy-contracts-test-service-route-challenge-py"></a>
### [`tests/proxy_contracts/test_service_route_challenge.py`](../tests/proxy_contracts/test_service_route_challenge.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_service_route_challenge.py::test_adopted_questions_bind_pending_answers_and_operator_decisions`](../tests/proxy_contracts/test_service_route_challenge.py#L126)
- [`tests/proxy_contracts/test_service_route_challenge.py::test_completed_check_survives_run_approval_and_receipt`](../tests/proxy_contracts/test_service_route_challenge.py#L163)
- [`tests/proxy_contracts/test_service_route_challenge.py::test_challenge_abandon_alternative_and_explicit_retry`](../tests/proxy_contracts/test_service_route_challenge.py#L292)
- [`tests/proxy_contracts/test_service_route_challenge.py::test_removed_service_keeps_old_challenge_readable_and_new_requests_visible`](../tests/proxy_contracts/test_service_route_challenge.py#L341)
- [`tests/proxy_contracts/test_service_route_challenge.py::test_forged_scope_and_refusal_do_not_create_more_operator_work`](../tests/proxy_contracts/test_service_route_challenge.py#L387)
- [`tests/proxy_contracts/test_service_route_challenge.py::test_route_exception_rechecks_current_authority`](../tests/proxy_contracts/test_service_route_challenge.py#L409)
- [`tests/proxy_contracts/test_service_route_challenge.py::test_restart_preserves_pending_scope_and_grant_expiry`](../tests/proxy_contracts/test_service_route_challenge.py#L458)
- [`tests/proxy_contracts/test_service_route_challenge.py::test_destination_and_literal_metacharacter_scope`](../tests/proxy_contracts/test_service_route_challenge.py#L486)
- [`tests/proxy_contracts/test_service_route_challenge.py::test_risk_grant_alone_cannot_admit_missing_route`](../tests/proxy_contracts/test_service_route_challenge.py#L503)
- [`tests/proxy_contracts/test_service_route_challenge.py::test_exception_preserves_other_enforcement`](../tests/proxy_contracts/test_service_route_challenge.py#L513)

<a id="witness-tests-proxy-contracts-test-shared-operator-approval-py"></a>
### [`tests/proxy_contracts/test_shared_operator_approval.py`](../tests/proxy_contracts/test_shared_operator_approval.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_shared_operator_approval.py::test_continuity_wrong_port_skips_the_approved_vz_tls_authority`](../tests/proxy_contracts/test_shared_operator_approval.py#L133)
- [`tests/proxy_contracts/test_shared_operator_approval.py::test_shared_operator_approval_is_scoped_and_retried`](../tests/proxy_contracts/test_shared_operator_approval.py#L164)
- [`tests/proxy_contracts/test_shared_operator_approval.py::test_connect_approval_requires_a_new_admission`](../tests/proxy_contracts/test_shared_operator_approval.py#L329)
- [`tests/proxy_contracts/test_shared_operator_approval.py::test_live_connect_keeps_its_admission_after_policy_reload`](../tests/proxy_contracts/test_shared_operator_approval.py#L382)
- [`tests/proxy_contracts/test_shared_operator_approval.py::test_expiring_host_allowance_changes_only_at_reload`](../tests/proxy_contracts/test_shared_operator_approval.py#L461)

<a id="witness-tests-proxy-contracts-test-operator-consumer-approval-py"></a>
### [`tests/proxy_contracts/test_operator_consumer_approval.py`](../tests/proxy_contracts/test_operator_consumer_approval.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_operator_consumer_approval.py::test_retained_operator_client_approves_exact_native_network_scope`](../tests/proxy_contracts/test_operator_consumer_approval.py#L171)
- [`tests/proxy_contracts/test_operator_consumer_approval.py::test_retained_operator_client_approves_and_denies_native_credentials`](../tests/proxy_contracts/test_operator_consumer_approval.py#L263)
- [`tests/proxy_contracts/test_operator_consumer_approval.py::test_installed_access_refuses_binding_submitted_before_service_decision`](../tests/proxy_contracts/test_operator_consumer_approval.py#L523)
- [`tests/proxy_contracts/test_operator_consumer_approval.py::test_installed_access_approves_exact_canonical_service`](../tests/proxy_contracts/test_operator_consumer_approval.py#L549)
- [`tests/proxy_contracts/test_operator_consumer_approval.py::test_installed_access_combined_approvals`](../tests/proxy_contracts/test_operator_consumer_approval.py#L641)
- [`tests/proxy_contracts/test_operator_consumer_approval.py::test_installed_access_approves_canonical_binding_and_once_effect`](../tests/proxy_contracts/test_operator_consumer_approval.py#L652)
- [`tests/proxy_contracts/test_operator_consumer_approval.py::test_installed_access_rejects_exact_canonical_request`](../tests/proxy_contracts/test_operator_consumer_approval.py#L683)

<a id="witness-tests-proxy-contracts-test-installed-shared-approvals-py"></a>
### [`tests/proxy_contracts/test_installed_shared_approvals.py`](../tests/proxy_contracts/test_installed_shared_approvals.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_installed_shared_approvals.py::test_fresh_reviewer_attention_cutoff_records_all_prior_edges`](../tests/proxy_contracts/test_installed_shared_approvals.py#L32)
- [`tests/proxy_contracts/test_installed_shared_approvals.py::test_helper_consumer_refuses_unowned_runtime_before_guest_effects`](../tests/proxy_contracts/test_installed_shared_approvals.py#L95)
- [`tests/proxy_contracts/test_installed_shared_approvals.py::test_helper_consumer_failed_model_keeps_native_approval_and_owned_cleanup`](../tests/proxy_contracts/test_installed_shared_approvals.py#L139)

<a id="witness-tests-proxy-contracts-test-guard-approval-audit-py"></a>
### [`tests/proxy_contracts/test_guard_approval_audit.py`](../tests/proxy_contracts/test_guard_approval_audit.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_guard_approval_audit.py::test_guard_prompt_waits_for_audit_append`](../tests/proxy_contracts/test_guard_approval_audit.py#L39)

<a id="witness-tests-proxy-contracts-test-github-factory-access-py"></a>
### [`tests/proxy_contracts/test_github_factory_access.py`](../tests/proxy_contracts/test_github_factory_access.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_github_factory_access.py::test_github_https_transport_and_enclosed_scope`](../tests/proxy_contracts/test_github_factory_access.py#L93)
- [`tests/proxy_contracts/test_github_factory_access.py::test_github_binding_denies_unselected_operations`](../tests/proxy_contracts/test_github_factory_access.py#L144)
- [`tests/proxy_contracts/test_github_factory_access.py::test_github_repository_read_write_and_redirect_scope`](../tests/proxy_contracts/test_github_factory_access.py#L173)

<a id="witness-tests-proxy-contracts-test-media-recipe-gateway-py"></a>
### [`tests/proxy_contracts/test_media_recipe_gateway.py`](../tests/proxy_contracts/test_media_recipe_gateway.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_media_recipe_gateway.py::test_media_dispatch_cannot_change_source_destination_job_or_command`](../tests/proxy_contracts/test_media_recipe_gateway.py#L28)

<a id="witness-tests-proxy-contracts-test-control-updates-py"></a>
### [`tests/proxy_contracts/test_control_updates.py`](../tests/proxy_contracts/test_control_updates.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_control_updates.py::test_signed_cli_push_receipt_is_separate_from_adoption`](../tests/proxy_contracts/test_control_updates.py#L111)
- [`tests/proxy_contracts/test_control_updates.py::test_installed_signed_v1_v2_updates_enforce_checks_and_recover`](../tests/proxy_contracts/test_control_updates.py#L149)

<a id="witness-tests-proxy-contracts-test-https-contract-py"></a>
### [`tests/proxy_contracts/test_https_contract.py`](../tests/proxy_contracts/test_https_contract.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_https_contract.py::test_preserved_upstream_chain_variants`](../tests/proxy_contracts/test_https_contract.py#L86)
- [`tests/proxy_contracts/test_https_contract.py::test_connect_has_no_http_path`](../tests/proxy_contracts/test_https_contract.py#L106)
Selection: phase `proxy` (host); phase `package-tls` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_https_contract.py::test_https_origin_verification`](../tests/proxy_contracts/test_https_contract.py#L154)
Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_https_contract.py::test_https_not_yet_valid_origin_certificate_is_rejected`](../tests/proxy_contracts/test_https_contract.py#L256)
- [`tests/proxy_contracts/test_https_contract.py::test_https_origin_requires_client_certificate_before_http`](../tests/proxy_contracts/test_https_contract.py#L520)
- [`tests/proxy_contracts/test_https_contract.py::test_https_tls12_origin_records_version_and_cipher`](../tests/proxy_contracts/test_https_contract.py#L660)
- [`tests/proxy_contracts/test_https_contract.py::test_host_flow_records_direct_dial_refusal`](../tests/proxy_contracts/test_https_contract.py#L791)

<a id="witness-tests-proxy-contracts-test-https-trust-continuity-py"></a>
### [`tests/proxy_contracts/test_https_trust_continuity.py`](../tests/proxy_contracts/test_https_trust_continuity.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_https_trust_continuity.py::test_upstream_tls_uses_logical_name_sni_and_additional_ca`](../tests/proxy_contracts/test_https_trust_continuity.py#L152)

<a id="witness-tests-proxy-contracts-test-raw-http-gateway-boundary-py"></a>
### [`tests/proxy_contracts/test_raw_http_gateway_boundary.py`](../tests/proxy_contracts/test_raw_http_gateway_boundary.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_raw_http_gateway_boundary.py::test_raw_headers_framing_and_gateway_route_agree_with_forwarded_bytes`](../tests/proxy_contracts/test_raw_http_gateway_boundary.py#L216)
- [`tests/proxy_contracts/test_raw_http_gateway_boundary.py::test_conflicting_request_framing_cannot_reinterpret_the_next_request`](../tests/proxy_contracts/test_raw_http_gateway_boundary.py#L414)
- [`tests/proxy_contracts/test_raw_http_gateway_boundary.py::test_reused_http1_connection_rechecks_destination_credential_and_agent`](../tests/proxy_contracts/test_raw_http_gateway_boundary.py#L484)

<a id="witness-tests-proxy-contracts-test-allowed-chunked-framing-py"></a>
### [`tests/proxy_contracts/test_allowed_chunked_framing.py`](../tests/proxy_contracts/test_allowed_chunked_framing.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_allowed_chunked_framing.py::test_allowed_chunked_request_finishes_at_origin`](../tests/proxy_contracts/test_allowed_chunked_framing.py#L187)

<a id="witness-tests-proxy-contracts-test-authority-consistency-py"></a>
### [`tests/proxy_contracts/test_authority_consistency.py`](../tests/proxy_contracts/test_authority_consistency.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_authority_consistency.py::test_absolute_authority_and_host_keep_credential_on_one_route`](../tests/proxy_contracts/test_authority_consistency.py#L356)
- [`tests/proxy_contracts/test_authority_consistency.py::test_absolute_root_dot_host_and_userinfo_do_not_change_route`](../tests/proxy_contracts/test_authority_consistency.py#L414)
- [`tests/proxy_contracts/test_authority_consistency.py::test_explicitly_allowed_root_dot_target_preserves_signed_request`](../tests/proxy_contracts/test_authority_consistency.py#L459)
- [`tests/proxy_contracts/test_authority_consistency.py::test_inner_port_and_root_dot_authorities_do_not_inherit_connect`](../tests/proxy_contracts/test_authority_consistency.py#L488)
- [`tests/proxy_contracts/test_authority_consistency.py::test_connect_inner_authority_sni_and_verification_stay_scoped`](../tests/proxy_contracts/test_authority_consistency.py#L560)
- [`tests/proxy_contracts/test_authority_consistency.py::test_idna_authority_keeps_credential_on_admitted_route`](../tests/proxy_contracts/test_authority_consistency.py#L754)
- [`tests/proxy_contracts/test_authority_consistency.py::test_absolute_ipv6_conflict_forwards_bracketed_admitted_host`](../tests/proxy_contracts/test_authority_consistency.py#L836)

<a id="witness-tests-proxy-contracts-test-authority-parent-fixture-py"></a>
### [`tests/proxy_contracts/test_authority_parent_fixture.py`](../tests/proxy_contracts/test_authority_parent_fixture.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_authority_parent_fixture.py::test_established_connect_client_close_is_clean`](../tests/proxy_contracts/test_authority_parent_fixture.py#L59)
- [`tests/proxy_contracts/test_authority_parent_fixture.py::test_established_connect_upstream_reset_is_still_an_error`](../tests/proxy_contracts/test_authority_parent_fixture.py#L73)
- [`tests/proxy_contracts/test_authority_parent_fixture.py::test_request_errors_remain_visible`](../tests/proxy_contracts/test_authority_parent_fixture.py#L91)
- [`tests/proxy_contracts/test_authority_parent_fixture.py::test_unexpected_relay_error_remains_visible`](../tests/proxy_contracts/test_authority_parent_fixture.py#L108)
- [`tests/proxy_contracts/test_authority_parent_fixture.py::test_client_reset_preserves_existing_errors`](../tests/proxy_contracts/test_authority_parent_fixture.py#L128)

<a id="witness-tests-proxy-contracts-test-http1-handoff-contract-py"></a>
### [`tests/proxy_contracts/test_http1_handoff_contract.py`](../tests/proxy_contracts/test_http1_handoff_contract.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_http1_handoff_contract.py::test_http1_handoff_preserves_expect_and_bodyless_followups`](../tests/proxy_contracts/test_http1_handoff_contract.py#L294)
- [`tests/proxy_contracts/test_http1_handoff_contract.py::test_http1_response_cancel_keeps_next_request_and_agent_decision_clean`](../tests/proxy_contracts/test_http1_handoff_contract.py#L357)
- [`tests/proxy_contracts/test_http1_handoff_contract.py::test_http1_handoff_preserves_request_trailers`](../tests/proxy_contracts/test_http1_handoff_contract.py#L440)
- [`tests/proxy_contracts/test_http1_handoff_contract.py::test_http1_handoff_rejects_truncated_request_before_origin_completion`](../tests/proxy_contracts/test_http1_handoff_contract.py#L476)

<a id="witness-tests-proxy-contracts-test-http2-contract-py"></a>
### [`tests/proxy_contracts/test_http2_contract.py`](../tests/proxy_contracts/test_http2_contract.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_http2_contract.py::test_h2_requests_rejection_closes_before_settings_ack`](../tests/proxy_contracts/test_http2_contract.py#L531)
- [`tests/proxy_contracts/test_http2_contract.py::test_upload_response_wait_requires_origin_progress`](../tests/proxy_contracts/test_http2_contract.py#L592)
- [`tests/proxy_contracts/test_http2_contract.py::test_http2_large_upload_preserves_streaming_and_required_body_checks`](../tests/proxy_contracts/test_http2_contract.py#L637)
- [`tests/proxy_contracts/test_http2_contract.py::test_http2_credential_headers_deny_held_body_and_keep_sibling`](../tests/proxy_contracts/test_http2_contract.py#L715)
- [`tests/proxy_contracts/test_http2_contract.py::test_concurrent_http2_streams_keep_agent_and_request_identity`](../tests/proxy_contracts/test_http2_contract.py#L842)
- [`tests/proxy_contracts/test_http2_contract.py::test_http2_mixed_stream_decisions_and_http1_control`](../tests/proxy_contracts/test_http2_contract.py#L872)
- [`tests/proxy_contracts/test_http2_contract.py::test_h2_cancellation_origin_flushes_sibling_without_another_client_frame`](../tests/proxy_contracts/test_http2_contract.py#L997)
- [`tests/proxy_contracts/test_http2_contract.py::test_http2_cancelled_stream_does_not_cancel_independent_stream`](../tests/proxy_contracts/test_http2_contract.py#L1043)
- [`tests/proxy_contracts/test_http2_contract.py::test_https_protocol_negotiation_delivers_allowed_request`](../tests/proxy_contracts/test_http2_contract.py#L1212)
- [`tests/proxy_contracts/test_http2_contract.py::test_http2_inner_authorities_cannot_change_destination`](../tests/proxy_contracts/test_http2_contract.py#L1247)

<a id="witness-tests-proxy-contracts-test-http2-gate-py"></a>
### [`tests/proxy_contracts/test_http2_gate.py`](../tests/proxy_contracts/test_http2_gate.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_http2_gate.py::test_early_response_retains_validated_upload_evidence`](../tests/proxy_contracts/test_http2_gate.py#L129)
- [`tests/proxy_contracts/test_http2_gate.py::test_cold_and_warm_h2_streams_reach_origin_before_gate`](../tests/proxy_contracts/test_http2_gate.py#L196)
- [`tests/proxy_contracts/test_http2_gate.py::test_gated_stream_keeps_snapshot_while_new_streams_observe_reload`](../tests/proxy_contracts/test_http2_gate.py#L233)
- [`tests/proxy_contracts/test_http2_gate.py::test_stalled_old_tls_handshake_does_not_hold_new_runtime_session`](../tests/proxy_contracts/test_http2_gate.py#L262)
- [`tests/proxy_contracts/test_http2_gate.py::test_held_and_mixed_policy_streams_do_not_share_approval_or_budget`](../tests/proxy_contracts/test_http2_gate.py#L287)
- [`tests/proxy_contracts/test_http2_gate.py::test_shared_h2_charges_each_global_or_host_budget_once_and_keeps_reload_state`](../tests/proxy_contracts/test_http2_gate.py#L333)
- [`tests/proxy_contracts/test_http2_gate.py::test_upstream_settings_limit_and_request_reset_keep_staged_siblings`](../tests/proxy_contracts/test_http2_gate.py#L363)
- [`tests/proxy_contracts/test_http2_gate.py::test_stalled_h2_response_reader_does_not_hold_gated_siblings`](../tests/proxy_contracts/test_http2_gate.py#L394)
- [`tests/proxy_contracts/test_http2_gate.py::test_goaway_reconnects_without_replaying_requests`](../tests/proxy_contracts/test_http2_gate.py#L427)
- [`tests/proxy_contracts/test_http2_gate.py::test_h2_to_h1_fallback_keeps_small_request_completion_barrier`](../tests/proxy_contracts/test_http2_gate.py#L447)
- [`tests/proxy_contracts/test_http2_gate.py::test_reset_request_never_becomes_origin_eom_while_siblings_continue`](../tests/proxy_contracts/test_http2_gate.py#L473)
- [`tests/proxy_contracts/test_http2_gate.py::test_gated_h2_reuses_the_configured_parent_connect`](../tests/proxy_contracts/test_http2_gate.py#L503)
- [`tests/proxy_contracts/test_http2_gate.py::test_repeated_h2_batches_bound_fds_memory_and_close_origin_socket`](../tests/proxy_contracts/test_http2_gate.py#L545)
- [`tests/proxy_contracts/test_http2_gate.py::test_shutdown_closes_active_h2_session_without_completing_gated_requests`](../tests/proxy_contracts/test_http2_gate.py#L570)
- [`tests/proxy_contracts/test_http2_gate.py::test_applicable_h2_inspection_keeps_pre_egress_enforcement`](../tests/proxy_contracts/test_http2_gate.py#L591)
- [`tests/proxy_contracts/test_http2_gate.py::test_unavailable_h2_body_cannot_bypass_a_required_blocking_scan`](../tests/proxy_contracts/test_http2_gate.py#L625)
- [`tests/proxy_contracts/test_http2_gate.py::test_gateway_h2_buffers_only_when_applicable_contract_needs_body`](../tests/proxy_contracts/test_http2_gate.py#L673)

<a id="witness-tests-proxy-contracts-test-http2-gate-timing-py"></a>
### [`tests/proxy_contracts/test_http2_gate_timing.py`](../tests/proxy_contracts/test_http2_gate_timing.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_http2_gate_timing.py::test_gated_race_overlaps_direct_and_intercepted_but_serial_control_does_not`](../tests/proxy_contracts/test_http2_gate_timing.py#L67)
Selection: optional: select `SAFEYOLO_H2_GATE_LIFECYCLE` = `1` (real idle timeout witness is opt-in); phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_http2_gate_timing.py::test_idle_session_closes_at_origin_and_next_stream_reconnects`](../tests/proxy_contracts/test_http2_gate_timing.py#L88)
Selection: optional: select `SAFEYOLO_H2_GATE_BENCHMARK` = `1` (controlled timing lane is opt-in); phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_http2_gate_timing.py::test_100_warm_batches_direct_and_intercepted`](../tests/proxy_contracts/test_http2_gate_timing.py#L122)

<a id="witness-tests-proxy-contracts-test-http-contract-py"></a>
### [`tests/proxy_contracts/test_http_contract.py`](../tests/proxy_contracts/test_http_contract.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_http_contract.py::test_two_agent_http_policy_and_attribution`](../tests/proxy_contracts/test_http_contract.py#L44)
- [`tests/proxy_contracts/test_http_contract.py::test_generated_request_ids_follow_owned_effects`](../tests/proxy_contracts/test_http_contract.py#L48)
- [`tests/proxy_contracts/test_http_contract.py::test_enforced_context_and_scoped_request_evidence`](../tests/proxy_contracts/test_http_contract.py#L128)
- [`tests/proxy_contracts/test_http_contract.py::test_connect_and_inner_request_ids_keep_scoped_connection_evidence`](../tests/proxy_contracts/test_http_contract.py#L359)
- [`tests/proxy_contracts/test_http_contract.py::test_reserved_hosts_stay_local_and_do_not_contact_parent`](../tests/proxy_contracts/test_http_contract.py#L487)
- [`tests/proxy_contracts/test_http_contract.py::test_reserved_audit_wait_accepts_a_late_matching_row`](../tests/proxy_contracts/test_http_contract.py#L499)
- [`tests/proxy_contracts/test_http_contract.py::test_reserved_audit_wait_rejects_absent_or_wrong_rows`](../tests/proxy_contracts/test_http_contract.py#L547)
- [`tests/proxy_contracts/test_http_contract.py::test_via_self_loop_stays_local_and_distinct_instance_reaches_parent`](../tests/proxy_contracts/test_http_contract.py#L630)
- [`tests/proxy_contracts/test_http_contract.py::test_streamed_response_delivers_before_release_and_keeps_control_live`](../tests/proxy_contracts/test_http_contract.py#L737)
- [`tests/proxy_contracts/test_http_contract.py::test_slow_consumer_keeps_allowed_request_and_authenticated_admin_live`](../tests/proxy_contracts/test_http_contract.py#L751)
- [`tests/proxy_contracts/test_http_contract.py::test_repeated_concurrent_short_requests_keep_authenticated_admin_live`](../tests/proxy_contracts/test_http_contract.py#L779)
- [`tests/proxy_contracts/test_http_contract.py::test_short_https_requests_record_counts_latency_resources_and_control`](../tests/proxy_contracts/test_http_contract.py#L791)
- [`tests/proxy_contracts/test_http_contract.py::test_short_requests_report_warmup_quiet_and_repeated_resource_phases`](../tests/proxy_contracts/test_http_contract.py#L817)
- [`tests/proxy_contracts/test_http_contract.py::test_cancelled_sse_releases_upstream_and_keeps_other_request_live`](../tests/proxy_contracts/test_http_contract.py#L859)
- [`tests/proxy_contracts/test_http_contract.py::test_concurrent_policy_decisions_keep_agent_scope`](../tests/proxy_contracts/test_http_contract.py#L882)
- [`tests/proxy_contracts/test_http_contract.py::test_persistent_http1_requests_keep_routing_and_identity_isolated`](../tests/proxy_contracts/test_http_contract.py#L929)

<a id="witness-tests-proxy-contracts-test-http-test-context-py"></a>
### [`tests/proxy_contracts/test_http_test_context.py`](../tests/proxy_contracts/test_http_test_context.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_http_test_context.py::test_missing_context_blocks_before_parent_accept_without_waiting_for_body`](../tests/proxy_contracts/test_http_test_context.py#L177)
- [`tests/proxy_contracts/test_http_test_context.py::test_valid_explicit_context_preserves_bodies_and_trusted_source_phases`](../tests/proxy_contracts/test_http_test_context.py#L199)
- [`tests/proxy_contracts/test_http_test_context.py::test_declared_context_stays_in_its_trusted_slot_and_malformed_header_cannot_fall_back`](../tests/proxy_contracts/test_http_test_context.py#L216)
- [`tests/proxy_contracts/test_http_test_context.py::test_content_decode_failure_preserves_wire_bytes_and_reached_event_phase`](../tests/proxy_contracts/test_http_test_context.py#L238)
- [`tests/proxy_contracts/test_http_test_context.py::test_completed_large_request_preserves_bytes_and_has_both_provenance_phases`](../tests/proxy_contracts/test_http_test_context.py#L252)
- [`tests/proxy_contracts/test_http_test_context.py::test_ordinary_early_response_before_request_eom_has_no_provenance`](../tests/proxy_contracts/test_http_test_context.py#L270)

<a id="witness-tests-proxy-contracts-test-request-headers-py"></a>
### [`tests/proxy_contracts/test_request_headers.py`](../tests/proxy_contracts/test_request_headers.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_request_headers.py::test_source_header_hygiene_reaches_owned_origin`](../tests/proxy_contracts/test_request_headers.py#L52)

<a id="witness-tests-proxy-contracts-test-request-streaming-inspection-py"></a>
### [`tests/proxy_contracts/test_request_streaming_inspection.py`](../tests/proxy_contracts/test_request_streaming_inspection.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_request_streaming_inspection.py::test_request_inspection_before_and_after_streaming_boundary`](../tests/proxy_contracts/test_request_streaming_inspection.py#L289)
- [`tests/proxy_contracts/test_request_streaming_inspection.py::test_log_only_body_rules_preserve_streaming_bytes_and_evidence`](../tests/proxy_contracts/test_request_streaming_inspection.py#L357)
- [`tests/proxy_contracts/test_request_streaming_inspection.py::test_python_chunked_url_rule_blocks_at_head`](../tests/proxy_contracts/test_request_streaming_inspection.py#L434)
- [`tests/proxy_contracts/test_request_streaming_inspection.py::test_streamed_network_policy_decision_precedes_origin_bytes`](../tests/proxy_contracts/test_request_streaming_inspection.py#L447)
- [`tests/proxy_contracts/test_request_streaming_inspection.py::test_capture_limit_does_not_limit_buffered_inspection`](../tests/proxy_contracts/test_request_streaming_inspection.py#L490)

<a id="witness-tests-proxy-contracts-test-selected-ip-py"></a>
### [`tests/proxy_contracts/test_selected_ip.py`](../tests/proxy_contracts/test_selected_ip.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_selected_ip.py::test_numeric_connect_selects_hostname_parent_and_linked_explain`](../tests/proxy_contracts/test_selected_ip.py#L89)
- [`tests/proxy_contracts/test_selected_ip.py::test_ambiguous_connect_ends_without_any_outbound_attempt`](../tests/proxy_contracts/test_selected_ip.py#L143)
- [`tests/proxy_contracts/test_selected_ip.py::test_installed_curl_selected_ip_keeps_tls_http_credential_and_evidence`](../tests/proxy_contracts/test_selected_ip.py#L251)
- [`tests/proxy_contracts/test_selected_ip.py::test_connect_explain_uses_actual_descendants_and_keeps_agent_scope`](../tests/proxy_contracts/test_selected_ip.py#L327)
- [`tests/proxy_contracts/test_selected_ip.py::test_literal_ip_tls_without_dns_sni_can_select_its_numeric_route`](../tests/proxy_contracts/test_selected_ip.py#L374)
- [`tests/proxy_contracts/test_selected_ip.py::test_selected_parent_failure_never_contacts_origin_or_loses_explain_id`](../tests/proxy_contracts/test_selected_ip.py#L398)
- [`tests/proxy_contracts/test_selected_ip.py::test_selected_origin_certificate_failure_remains_explainable`](../tests/proxy_contracts/test_selected_ip.py#L431)
- [`tests/proxy_contracts/test_selected_ip.py::test_fragmented_client_hello_selects_only_after_complete_information`](../tests/proxy_contracts/test_selected_ip.py#L515)
- [`tests/proxy_contracts/test_selected_ip.py::test_operator_mapping_scope_conflict_reconnect_and_config_change`](../tests/proxy_contracts/test_selected_ip.py#L557)
- [`tests/proxy_contracts/test_selected_ip.py::test_selected_ip_keeps_both_network_and_credential_policy`](../tests/proxy_contracts/test_selected_ip.py#L596)
- [`tests/proxy_contracts/test_selected_ip.py::test_selected_ip_cannot_turn_reserved_or_provider_names_into_ordinary_egress`](../tests/proxy_contracts/test_selected_ip.py#L646)
- [`tests/proxy_contracts/test_selected_ip.py::test_selected_tunnel_keeps_inner_authority_pinned`](../tests/proxy_contracts/test_selected_ip.py#L679)
- [`tests/proxy_contracts/test_selected_ip.py::test_named_mapping_does_not_admit_an_unrelated_sni`](../tests/proxy_contracts/test_selected_ip.py#L709)
- [`tests/proxy_contracts/test_selected_ip.py::test_redirect_receives_its_own_mapping_and_policy_checks`](../tests/proxy_contracts/test_selected_ip.py#L727)
- [`tests/proxy_contracts/test_selected_ip.py::test_installed_selected_ip_uses_existing_credential_approval_and_policy_reload`](../tests/proxy_contracts/test_selected_ip.py#L750)
- [`tests/proxy_contracts/test_selected_ip.py::test_mapped_admin_endpoint_is_blocked_before_selected_parent_contact`](../tests/proxy_contracts/test_selected_ip.py#L781)

<a id="witness-tests-proxy-contracts-test-te-gzip-handoff-py"></a>
### [`tests/proxy_contracts/test_te_gzip_handoff.py`](../tests/proxy_contracts/test_te_gzip_handoff.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_te_gzip_handoff.py::test_transfer_coding_and_next_response`](../tests/proxy_contracts/test_te_gzip_handoff.py#L232)
- [`tests/proxy_contracts/test_te_gzip_handoff.py::test_native_http10_rejects_unrepresentable_transfer_coding`](../tests/proxy_contracts/test_te_gzip_handoff.py#L267)
- [`tests/proxy_contracts/test_te_gzip_handoff.py::test_http2_client_http1_origin_transfer_coding`](../tests/proxy_contracts/test_te_gzip_handoff.py#L325)
- [`tests/proxy_contracts/test_te_gzip_handoff.py::test_transfer_coding_oracle_rejects_false_success`](../tests/proxy_contracts/test_te_gzip_handoff.py#L413)

<a id="witness-tests-proxy-contracts-test-tunnel-contract-py"></a>
### [`tests/proxy_contracts/test_tunnel_contract.py`](../tests/proxy_contracts/test_tunnel_contract.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_tunnel_contract.py::test_parent_connect_failure_never_falls_back_to_direct_origin`](../tests/proxy_contracts/test_tunnel_contract.py#L227)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_parent_connect_failure_does_not_retry_same_request`](../tests/proxy_contracts/test_tunnel_contract.py#L350)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_parent_connect_failure_recovers_on_later_parent_request`](../tests/proxy_contracts/test_tunnel_contract.py#L452)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_fragmented_tls_keeps_the_inner_request_decision`](../tests/proxy_contracts/test_tunnel_contract.py#L712)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_configured_tls_passthrough_scope_and_interception_failure`](../tests/proxy_contracts/test_tunnel_contract.py#L728)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_http_method_spelling_remains_inspected`](../tests/proxy_contracts/test_tunnel_contract.py#L889)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_http_method_spelling_still_requires_400_after_closed_write`](../tests/proxy_contracts/test_tunnel_contract.py#L930)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_connect_half_close_retains_the_opposite_direction`](../tests/proxy_contracts/test_tunnel_contract.py#L938)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_connect_server_first_then_client_half_close_keeps_final_response`](../tests/proxy_contracts/test_tunnel_contract.py#L992)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_repeated_raw_connect_cancellation_reclaims_origin_and_process_resources`](../tests/proxy_contracts/test_tunnel_contract.py#L1116)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_configured_passthrough_server_first_half_close_keeps_canonical_lifecycle`](../tests/proxy_contracts/test_tunnel_contract.py#L1303)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_configured_passthrough_denied_agent_has_no_origin_contact`](../tests/proxy_contracts/test_tunnel_contract.py#L1406)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_configured_passthrough_client_half_close_keeps_final_response`](../tests/proxy_contracts/test_tunnel_contract.py#L1451)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_configured_passthrough_refusal_records_error_after_no_accept`](../tests/proxy_contracts/test_tunnel_contract.py#L1536)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_configured_passthrough_graceful_shutdown_releases_live_socket`](../tests/proxy_contracts/test_tunnel_contract.py#L1581)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_denied_connect_does_not_contact_raw_origin`](../tests/proxy_contracts/test_tunnel_contract.py#L1655)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_incomplete_connect_client_half_close_does_not_dial_origin`](../tests/proxy_contracts/test_tunnel_contract.py#L1695)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_repeated_incomplete_connect_cancellation_reclaims_origin_and_process_resources`](../tests/proxy_contracts/test_tunnel_contract.py#L1841)
- [`tests/proxy_contracts/test_tunnel_contract.py::test_concurrent_incomplete_connect_cancellation_records_resource_peak`](../tests/proxy_contracts/test_tunnel_contract.py#L2020)
Selection: optional: select `SAFEYOLO_RUN_SSH_CONTRACT` = `1` (Opt-in owned OpenSSH daemon; requires installed ssh, ssh-keygen and sshd); phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_tunnel_contract.py::test_real_openssh_preserves_server_first_output_and_client_input`](../tests/proxy_contracts/test_tunnel_contract.py#L2248)

<a id="witness-tests-proxy-contracts-test-websocket-contract-py"></a>
### [`tests/proxy_contracts/test_websocket_contract.py`](../tests/proxy_contracts/test_websocket_contract.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_websocket_contract.py::test_d32_teardown_requires_proxy_control_delivery`](../tests/proxy_contracts/test_websocket_contract.py#L264)
- [`tests/proxy_contracts/test_websocket_contract.py::test_complete_fragmented_messages`](../tests/proxy_contracts/test_websocket_contract.py#L298)
- [`tests/proxy_contracts/test_websocket_contract.py::test_scan_pattern_split_across_fragments_with_interleaved_control`](../tests/proxy_contracts/test_websocket_contract.py#L429)
- [`tests/proxy_contracts/test_websocket_contract.py::test_scanner_across_websocket_storage_transition`](../tests/proxy_contracts/test_websocket_contract.py#L492)
- [`tests/proxy_contracts/test_websocket_contract.py::test_first_server_message_survives_coalesced_101_handoff`](../tests/proxy_contracts/test_websocket_contract.py#L586)
- [`tests/proxy_contracts/test_websocket_contract.py::test_idle_control_ping_pong_and_close_are_forwarded_exactly`](../tests/proxy_contracts/test_websocket_contract.py#L621)
- [`tests/proxy_contracts/test_websocket_contract.py::test_origin_close_after_client_close`](../tests/proxy_contracts/test_websocket_contract.py#L670)
- [`tests/proxy_contracts/test_websocket_contract.py::test_missing_origin_close_does_not_become_clean_reply`](../tests/proxy_contracts/test_websocket_contract.py#L733)
- [`tests/proxy_contracts/test_websocket_contract.py::test_denied_websocket_opens_no_origin_connection`](../tests/proxy_contracts/test_websocket_contract.py#L785)
- [`tests/proxy_contracts/test_websocket_contract.py::test_negotiated_websocket_messages_and_inspection`](../tests/proxy_contracts/test_websocket_contract.py#L811)
- [`tests/proxy_contracts/test_websocket_contract.py::test_unoffered_origin_subprotocol_is_not_accepted`](../tests/proxy_contracts/test_websocket_contract.py#L907)
- [`tests/proxy_contracts/test_websocket_contract.py::test_websocket_schemes_rejected_before_origin_contact`](../tests/proxy_contracts/test_websocket_contract.py#L947)
- [`tests/proxy_contracts/test_websocket_contract.py::test_scanning_modes_and_compression_dictionary`](../tests/proxy_contracts/test_websocket_contract.py#L973)
- [`tests/proxy_contracts/test_websocket_contract.py::test_rule_reload_applies_to_an_existing_websocket`](../tests/proxy_contracts/test_websocket_contract.py#L1022)
- [`tests/proxy_contracts/test_websocket_contract.py::test_message_preceding_close_is_delivered`](../tests/proxy_contracts/test_websocket_contract.py#L1089)
- [`tests/proxy_contracts/test_websocket_contract.py::test_protocol_error_close_codes`](../tests/proxy_contracts/test_websocket_contract.py#L1131)
- [`tests/proxy_contracts/test_websocket_contract.py::test_shutdown_closes_open_websocket_peers`](../tests/proxy_contracts/test_websocket_contract.py#L1150)
- [`tests/proxy_contracts/test_websocket_contract.py::test_native_pending_fragment_disconnect`](../tests/proxy_contracts/test_websocket_contract.py#L1262)
- [`tests/proxy_contracts/test_websocket_contract.py::test_repeated_compressed_fragment_cancellation_records_process_resources`](../tests/proxy_contracts/test_websocket_contract.py#L1327)
- [`tests/proxy_contracts/test_websocket_contract.py::test_native_running_vm_inspection_cancellation`](../tests/proxy_contracts/test_websocket_contract.py#L1491)

<a id="witness-tests-proxy-contracts-test-sse-shutdown-py"></a>
### [`tests/proxy_contracts/test_sse_shutdown.py`](../tests/proxy_contracts/test_sse_shutdown.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_sse_shutdown.py::test_early_sse_disconnect_exits_and_restarts`](../tests/proxy_contracts/test_sse_shutdown.py#L109)
- [`tests/proxy_contracts/test_sse_shutdown.py::test_live_sse_response_shutdown_behavior`](../tests/proxy_contracts/test_sse_shutdown.py#L176)
- [`tests/proxy_contracts/test_sse_shutdown.py::test_host_locates_quiet_sse_before_recovery`](../tests/proxy_contracts/test_sse_shutdown.py#L213)
- [`tests/proxy_contracts/test_sse_shutdown.py::test_host_locates_truncated_upstream_body`](../tests/proxy_contracts/test_sse_shutdown.py#L263)
- [`tests/proxy_contracts/test_sse_shutdown.py::test_host_distinguishes_inspection_replacement_from_upstream_reply`](../tests/proxy_contracts/test_sse_shutdown.py#L284)

<a id="witness-tests-proxy-contracts-test-tunnel-audit-wait-py"></a>
### [`tests/proxy_contracts/test_tunnel_audit_wait.py`](../tests/proxy_contracts/test_tunnel_audit_wait.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_tunnel_audit_wait.py::test_http_audit_wait_reads_delayed_complete_record`](../tests/proxy_contracts/test_tunnel_audit_wait.py#L14)
- [`tests/proxy_contracts/test_tunnel_audit_wait.py::test_http_audit_wait_fails_for_missing_evidence`](../tests/proxy_contracts/test_tunnel_audit_wait.py#L36)

<a id="witness-tests-proxy-contracts-test-configured-parent-boundary-py"></a>
### [`tests/proxy_contracts/test_configured_parent_boundary.py`](../tests/proxy_contracts/test_configured_parent_boundary.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_configured_parent_boundary.py::test_configured_parent_http_connect_failure_and_direct_control`](../tests/proxy_contracts/test_configured_parent_boundary.py#L152)
- [`tests/proxy_contracts/test_configured_parent_boundary.py::test_selected_parent_mixed_agents_http_connect_and_spoofed_headers`](../tests/proxy_contracts/test_configured_parent_boundary.py#L285)
- [`tests/proxy_contracts/test_configured_parent_boundary.py::test_parent_agent_filter_default_keeps_global_parent`](../tests/proxy_contracts/test_configured_parent_boundary.py#L343)
- [`tests/proxy_contracts/test_configured_parent_boundary.py::test_selected_parent_connection_failure_has_no_direct_fallback`](../tests/proxy_contracts/test_configured_parent_boundary.py#L368)
- [`tests/proxy_contracts/test_configured_parent_boundary.py::test_destination_filter_mixed_http_and_verified_https`](../tests/proxy_contracts/test_configured_parent_boundary.py#L436)
- [`tests/proxy_contracts/test_configured_parent_boundary.py::test_exact_destination_boundaries_and_connect_authority`](../tests/proxy_contracts/test_configured_parent_boundary.py#L509)
- [`tests/proxy_contracts/test_configured_parent_boundary.py::test_selected_parent_tls_failure_and_unmatched_direct_control`](../tests/proxy_contracts/test_configured_parent_boundary.py#L557)

<a id="witness-tests-proxy-contracts-test-operator-budgets-py"></a>
### [`tests/proxy_contracts/test_operator_budgets.py`](../tests/proxy_contracts/test_operator_budgets.py)

Selection: phase `proxy` (host); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_tests == 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.policy_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_operator_budgets.py::test_network_request_limit_scope_and_recovery`](../tests/proxy_contracts/test_operator_budgets.py#L208)
- [`tests/proxy_contracts/test_operator_budgets.py::test_network_request_limit_recovers_after_refill`](../tests/proxy_contracts/test_operator_budgets.py#L288)
- [`tests/proxy_contracts/test_operator_budgets.py::test_operator_exact_budget_reset_shares_state_and_retains_order`](../tests/proxy_contracts/test_operator_budgets.py#L330)
- [`tests/proxy_contracts/test_operator_budgets.py::test_operator_all_reset_clears_global_limit_with_auth_and_shield_boundaries`](../tests/proxy_contracts/test_operator_budgets.py#L367)
- [`tests/proxy_contracts/test_operator_budgets.py::test_operator_malformed_budget_reset_is_terminal_without_mutation`](../tests/proxy_contracts/test_operator_budgets.py#L423)
- [`tests/proxy_contracts/test_operator_budgets.py::test_operator_python_rejected_numeric_body_does_not_reset_budget`](../tests/proxy_contracts/test_operator_budgets.py#L473)

<a id="witness-tests-proxy-contracts-test-agent-api-budgets-py"></a>
### [`tests/proxy_contracts/test_agent_api_budgets.py`](../tests/proxy_contracts/test_agent_api_budgets.py)

Selection: phase `proxy` (host); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_tests == 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.policy_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_agent_api_budgets.py::test_agent_api_budgets_empty_schema_is_shared`](../tests/proxy_contracts/test_agent_api_budgets.py#L57)
- [`tests/proxy_contracts/test_agent_api_budgets.py::test_agent_api_budgets_reuses_local_auth_and_method_checks`](../tests/proxy_contracts/test_agent_api_budgets.py#L71)
- [`tests/proxy_contracts/test_agent_api_budgets.py::test_agent_api_budgets_preview_and_denial_do_not_charge`](../tests/proxy_contracts/test_agent_api_budgets.py#L76)
- [`tests/proxy_contracts/test_agent_api_budgets.py::test_agent_api_budgets_retained_counter_uses_last_valid_rule`](../tests/proxy_contracts/test_agent_api_budgets.py#L114)
- [`tests/proxy_contracts/test_agent_api_budgets.py::test_agent_api_budgets_host_and_global_keys_keep_charge_order`](../tests/proxy_contracts/test_agent_api_budgets.py#L142)
- [`tests/proxy_contracts/test_agent_api_budgets.py::test_agent_api_budgets_does_not_serialize_unrelated_temporal_baseline`](../tests/proxy_contracts/test_agent_api_budgets.py#L178)

<a id="witness-tests-proxy-contracts-test-connect-budgets-py"></a>
### [`tests/proxy_contracts/test_connect_budgets.py`](../tests/proxy_contracts/test_connect_budgets.py)

Selection: phase `proxy` (host); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_tests == 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.policy_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_connect_budgets.py::test_network_connect_limit_recovers_after_refill`](../tests/proxy_contracts/test_connect_budgets.py#L77)
- [`tests/proxy_contracts/test_connect_budgets.py::test_network_limits_count_reused_requests_and_fresh_tunnels`](../tests/proxy_contracts/test_connect_budgets.py#L198)
- [`tests/proxy_contracts/test_connect_budgets.py::test_network_connect_limit_scope_and_request_separation`](../tests/proxy_contracts/test_connect_budgets.py#L351)

<a id="witness-tests-proxy-contracts-test-circuit-bypass-py"></a>
### [`tests/proxy_contracts/test_circuit_bypass.py`](../tests/proxy_contracts/test_circuit_bypass.py)

Selection: phase `proxy` (host); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.circuit_tests == 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.circuit_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.circuit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_circuit_bypass.py::test_policy_bypass_skips_request_checks_but_records_completed_failure`](../tests/proxy_contracts/test_circuit_bypass.py#L52)
- [`tests/proxy_contracts/test_circuit_bypass.py::test_required_circuit_overrides_domain_and_client_bypass`](../tests/proxy_contracts/test_circuit_bypass.py#L85)
- [`tests/proxy_contracts/test_circuit_bypass.py::test_complete_429_counts_but_ordinary_4xx_does_not`](../tests/proxy_contracts/test_circuit_bypass.py#L119)

<a id="witness-tests-proxy-contracts-test-circuit-completion-py"></a>
### [`tests/proxy_contracts/test_circuit_completion.py`](../tests/proxy_contracts/test_circuit_completion.py)

Selection: phase `proxy` (host); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.circuit_tests == 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.circuit_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.circuit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_circuit_completion.py::test_only_complete_upstream_responses_change_live_failure_state`](../tests/proxy_contracts/test_circuit_completion.py#L115)
- [`tests/proxy_contracts/test_circuit_completion.py::test_outer_connect_has_no_circuit_response_hook`](../tests/proxy_contracts/test_circuit_completion.py#L170)

<a id="witness-tests-proxy-contracts-test-circuit-failure-recovery-py"></a>
### [`tests/proxy_contracts/test_circuit_failure_recovery.py`](../tests/proxy_contracts/test_circuit_failure_recovery.py)

Selection: phase `proxy` (host); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.circuit_tests == 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.circuit_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.circuit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_circuit_failure_recovery.py::test_parent_failure_opens_only_its_host_and_half_open_probe_recovers`](../tests/proxy_contracts/test_circuit_failure_recovery.py#L86)

<a id="witness-tests-proxy-contracts-test-circuit-reload-py"></a>
### [`tests/proxy_contracts/test_circuit_reload.py`](../tests/proxy_contracts/test_circuit_reload.py)

Selection: phase `proxy` (host); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.circuit_tests == 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.circuit_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.circuit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_circuit_reload.py::test_policy_reload_preserves_live_circuit_state_and_uses_new_settings`](../tests/proxy_contracts/test_circuit_reload.py#L89)
- [`tests/proxy_contracts/test_circuit_reload.py::test_old_admitted_response_uses_current_policy_after_reload`](../tests/proxy_contracts/test_circuit_reload.py#L151)
- [`tests/proxy_contracts/test_circuit_reload.py::test_graceful_restart_retains_saved_failure_state_and_resets_counters`](../tests/proxy_contracts/test_circuit_reload.py#L225)

<a id="witness-tests-proxy-contracts-test-operator-circuits-py"></a>
### [`tests/proxy_contracts/test_operator_circuits.py`](../tests/proxy_contracts/test_operator_circuits.py)

Selection: phase `proxy` (host); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.circuit_tests == 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.circuit_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.circuit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_operator_circuits.py::test_operator_reset_reopens_admission_for_shared_completed_failures`](../tests/proxy_contracts/test_operator_circuits.py#L220)
- [`tests/proxy_contracts/test_operator_circuits.py::test_circuit_controls_do_not_count_failures`](../tests/proxy_contracts/test_operator_circuits.py#L264)

<a id="witness-proxy-src-policy-budgets-rs-budgets-tests"></a>
### [`proxy/src/policy/budgets.rs`](../proxy/src/policy/budgets.rs)

Selection: [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_unit_tests == 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.policy_unit_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.policy_unit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.policy_unit_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.policy_unit_tests == 'true'`).

- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib budgets::tests::reset_keeps_other_timestamps_and_does_not_consult_reporting -- --exact`](../proxy/src/policy/budgets.rs#L196)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib budgets::tests::invalid_resource_precedes_poisoned_lock_without_exposing_values -- --exact`](../proxy/src/policy/budgets.rs#L248)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib budgets::tests::shared_destination_parser_matches_actual_source_forms -- --exact`](../proxy/src/policy/budgets.rs#L278)

<a id="witness-proxy-src-policy-tests-rs"></a>
### [`proxy/src/policy/tests.rs`](../proxy/src/policy/tests.rs)

Selection: [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_unit_tests == 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.policy_unit_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.policy_unit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.policy_unit_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.policy_unit_tests == 'true'`).

- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::network_rule_precedence_preserves_agents_ports_simple_denials_and_task_overrides -- --exact`](../proxy/src/policy/tests.rs#L38)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::method_and_path_conditions_keep_unicode_case_and_literal_prefix -- --exact`](../proxy/src/policy/tests.rs#L86)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::inferred_rules_never_become_authority -- --exact`](../proxy/src/policy/tests.rs#L115)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::previews_connect_and_global_limits_keep_separate_atomic_counters -- --exact`](../proxy/src/policy/tests.rs#L131)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::task_budget_uses_the_lower_ceiling_and_reset_preserves_global_keys -- --exact`](../proxy/src/policy/tests.rs#L167)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::reload_and_clones_retain_the_private_state_and_reset_does_not_reset_evaluations -- --exact`](../proxy/src/policy/tests.rs#L204)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::port_and_clock_errors_keep_evaluation_order_and_do_not_spend_budgets -- --exact`](../proxy/src/policy/tests.rs#L220)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::unavailable_feeds_deny_before_matching_or_delegation -- --exact`](../proxy/src/policy/tests.rs#L249)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::delegation_only_changes_prompt_and_still_charges_the_global_budget -- --exact`](../proxy/src/policy/tests.rs#L268)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::recognized_credentials_skip_only_the_unknown_default -- --exact`](../proxy/src/policy/tests.rs#L298)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::credential_limits_share_hmacs_and_stay_separate_from_network_and_global_limits -- --exact`](../proxy/src/policy/tests.rs#L340)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::gateway_routes_keep_literal_paths_missing_condition_context_and_raw_budgets -- --exact`](../proxy/src/policy/tests.rs#L378)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::generated_route_replacement_keeps_authored_rules -- --exact`](../proxy/src/policy/tests.rs#L413)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::required_addons_resist_task_domain_and_client_bypasses -- --exact`](../proxy/src/policy/tests.rs#L459)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::concurrent_clones_charge_once_under_the_same_lock -- --exact`](../proxy/src/policy/tests.rs#L485)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::poisoned_tracker_is_an_explicit_reporting_error -- --exact`](../proxy/src/policy/tests.rs#L512)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::exhausted_limit_identifies_the_first_refusal_without_exposing_a_key -- --exact`](../proxy/src/policy/tests.rs#L547)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::host_rule_expiry_filters_simple_wildcard_and_agent_rules_before_precedence -- --exact`](../proxy/src/policy/tests.rs#L592)
- [`cargo test --manifest-path proxy/src/policy/Cargo.toml --lib tests::host_rule_expiry_does_not_hide_the_baseline_or_change_delegation -- --exact`](../proxy/src/policy/tests.rs#L651)

<a id="witness-tests-proxy-contracts-test-native-blackbox-lifecycle-py"></a>
### [`tests/proxy_contracts/test_native_blackbox_lifecycle.py`](../tests/proxy_contracts/test_native_blackbox_lifecycle.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_blackbox_lifecycle.py::test_native_lifecycle_observes_changed_policy_while_admitted_sse_stays_live`](../tests/proxy_contracts/test_native_blackbox_lifecycle.py#L36)
- [`tests/proxy_contracts/test_native_blackbox_lifecycle.py::test_native_lifecycle_load_observation_distinguishes_old_rejected_and_unapplied_policy`](../tests/proxy_contracts/test_native_blackbox_lifecycle.py#L83)
- [`tests/proxy_contracts/test_native_blackbox_lifecycle.py::test_native_process_secrecy_consumer_observes_tokens_and_owned_process`](../tests/proxy_contracts/test_native_blackbox_lifecycle.py#L126)
- [`tests/proxy_contracts/test_native_blackbox_lifecycle.py::test_native_restart_consumer_uses_real_start_and_checks_sandbox_continuity`](../tests/proxy_contracts/test_native_blackbox_lifecycle.py#L166)
- [`tests/proxy_contracts/test_native_blackbox_lifecycle.py::test_native_lifecycle_consumer_retains_inactive_receipt_and_uses_configured_readiness`](../tests/proxy_contracts/test_native_blackbox_lifecycle.py#L236)
- [`tests/proxy_contracts/test_native_blackbox_lifecycle.py::test_native_start_waits_for_verified_readiness_and_bounds_owned_child`](../tests/proxy_contracts/test_native_blackbox_lifecycle.py#L288)
- [`tests/proxy_contracts/test_native_blackbox_lifecycle.py::test_native_stop_observer_waits_for_process_exit_and_rejects_a_live_birth`](../tests/proxy_contracts/test_native_blackbox_lifecycle.py#L499)
- [`tests/proxy_contracts/test_native_blackbox_lifecycle.py::test_native_host_smoke_preserves_configured_ca_failure_and_owned_cleanup`](../tests/proxy_contracts/test_native_blackbox_lifecycle.py#L532)

<a id="witness-tests-proxy-contracts-test-lifecycle-batch-py"></a>
### [`tests/proxy_contracts/test_lifecycle_batch.py`](../tests/proxy_contracts/test_lifecycle_batch.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_lifecycle_batch.py::test_mixed_cancellation_batches_drain_and_restart_same_listener`](../tests/proxy_contracts/test_lifecycle_batch.py#L258)

<a id="witness-tests-proxy-contracts-test-readiness-py"></a>
### [`tests/proxy_contracts/test_readiness.py`](../tests/proxy_contracts/test_readiness.py)

Selection: phase `proxy` (host); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_readiness.py::test_readiness_waits_for_this_child`](../tests/proxy_contracts/test_readiness.py#L13)
- [`tests/proxy_contracts/test_readiness.py::test_readiness_rejects_wrong_backend_marker`](../tests/proxy_contracts/test_readiness.py#L44)
- [`tests/proxy_contracts/test_readiness.py::test_readiness_rejects_stale_regular_file_for_socket`](../tests/proxy_contracts/test_readiness.py#L58)
- [`tests/proxy_contracts/test_readiness.py::test_readiness_rejects_nonaccepting_unix_socket`](../tests/proxy_contracts/test_readiness.py#L74)

<a id="witness-tests-proxy-contracts-test-first-agent-launch-py"></a>
### [`tests/proxy_contracts/test_first_agent_launch.py`](../tests/proxy_contracts/test_first_agent_launch.py)

Selection: phase `proxy` (host); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.installed_package.outcome == 'success'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_first_agent_launch.py::test_first_run_numbered_decisions_show_and_enforce_their_real_scope`](../tests/proxy_contracts/test_first_agent_launch.py#L59)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_credential_picker_does_not_attribute_old_requests_to_a_recreated_name`](../tests/proxy_contracts/test_first_agent_launch.py#L95)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_launch_refusal_has_no_setup_service_or_agent_effect`](../tests/proxy_contracts/test_first_agent_launch.py#L117)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_codex_client_api_key_copy_preserves_custody_policy_and_does_not_create_a_vault`](../tests/proxy_contracts/test_first_agent_launch.py#L256)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_return_launch_reuses_saved_codex_without_repeating_the_harness`](../tests/proxy_contracts/test_first_agent_launch.py#L320)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_return_launch_resolves_ambiguity_and_respects_explicit_harness`](../tests/proxy_contracts/test_first_agent_launch.py#L346)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_codex_launch_authorizes_selected_login_for_created_identity_before_startup`](../tests/proxy_contracts/test_first_agent_launch.py#L387)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_codex_launch_offers_passphrase_storage_on_its_first_import`](../tests/proxy_contracts/test_first_agent_launch.py#L456)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_locked_passphrase_start_keeps_services_and_unrelated_traffic_ready`](../tests/proxy_contracts/test_first_agent_launch.py#L480)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_codex_login_selection_uses_the_launch_config`](../tests/proxy_contracts/test_first_agent_launch.py#L594)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_codex_login_refusal_and_failed_selection_create_no_authority`](../tests/proxy_contracts/test_first_agent_launch.py#L617)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_codex_login_import_errors_preserve_owned_login_and_allow_cancellation`](../tests/proxy_contracts/test_first_agent_launch.py#L665)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_codex_auth_offers_only_actions_supported_by_inspected_sources`](../tests/proxy_contracts/test_first_agent_launch.py#L716)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_codex_authorization_failure_reports_and_retains_the_completed_copy`](../tests/proxy_contracts/test_first_agent_launch.py#L773)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_codex_retained_login_recovery_activates_only_its_selected_provider`](../tests/proxy_contracts/test_first_agent_launch.py#L826)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_missing_guest_retry_keeps_agent_setup_services_and_unrelated_traffic`](../tests/proxy_contracts/test_first_agent_launch.py#L924)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_unsupported_launch_harness_is_rejected_before_instance_mutation`](../tests/proxy_contracts/test_first_agent_launch.py#L1076)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_codex_launch_keeps_selected_authentication_on_setup_refusal`](../tests/proxy_contracts/test_first_agent_launch.py#L1094)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_pending_credential_list_does_not_derive_authority_from_retained_audit`](../tests/proxy_contracts/test_first_agent_launch.py#L1147)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_credential_retry_keeps_the_inspected_action`](../tests/proxy_contracts/test_first_agent_launch.py#L1185)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_credential_selection_retains_its_authority_and_rechecks_policy`](../tests/proxy_contracts/test_first_agent_launch.py#L1232)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_direct_credential_decision_keeps_the_selected_destination`](../tests/proxy_contracts/test_first_agent_launch.py#L1311)
- [`tests/proxy_contracts/test_first_agent_launch.py::test_credential_policy_write_cannot_bypass_canonical_approval`](../tests/proxy_contracts/test_first_agent_launch.py#L1350)

<a id="witness-tests-proxy-contracts-test-gateway-provider-py"></a>
### [`tests/proxy_contracts/test_gateway_provider.py`](../tests/proxy_contracts/test_gateway_provider.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_gateway_provider.py::test_native_service_tokens_reach_gateway_with_credential_guard_enabled`](../tests/proxy_contracts/test_gateway_provider.py#L61)
- [`tests/proxy_contracts/test_gateway_provider.py::test_native_unmapped_gateway_token_cannot_reach_parent`](../tests/proxy_contracts/test_gateway_provider.py#L166)
- [`tests/proxy_contracts/test_gateway_provider.py::test_provider_subordinate_bases_select_owned_ranges`](../tests/proxy_contracts/test_gateway_provider.py#L190)
- [`tests/proxy_contracts/test_gateway_provider.py::test_provider_subordinate_bases_require_a_complete_owned_range`](../tests/proxy_contracts/test_gateway_provider.py#L200)
- [`tests/proxy_contracts/test_gateway_provider.py::test_gateway_routes_only_authorized_calls_to_provider_stream`](../tests/proxy_contracts/test_gateway_provider.py#L231)

<a id="witness-tests-proxy-contracts-test-native-provider-recovery-py"></a>
### [`tests/proxy_contracts/test_native_provider_recovery.py`](../tests/proxy_contracts/test_native_provider_recovery.py)

Selection: optional: select `SAFEYOLO_971_RUNSC` explicitly (Explicit prepared provider-recovery Linux venue.); phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_provider_recovery.py::test_authorized_provider_survives_only_its_holder_loss`](../tests/proxy_contracts/test_native_provider_recovery.py#L109)

<a id="witness-tests-proxy-contracts-test-desktop-waiting-page-py"></a>
### [`tests/proxy_contracts/test_desktop_waiting_page.py`](../tests/proxy_contracts/test_desktop_waiting_page.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_desktop_waiting_page.py::test_silent_listener_recovers_in_same_page_with_live_history`](../tests/proxy_contracts/test_desktop_waiting_page.py#L144)
- [`tests/proxy_contracts/test_desktop_waiting_page.py::test_floating_controls_move_and_expand_when_fullscreen_is_denied`](../tests/proxy_contracts/test_desktop_waiting_page.py#L179)
- [`tests/proxy_contracts/test_desktop_waiting_page.py::test_desktop_clipboard_requires_explicit_transfer`](../tests/proxy_contracts/test_desktop_waiting_page.py#L246)
- [`tests/proxy_contracts/test_desktop_waiting_page.py::test_diagnostics_scroll_without_resizing_the_panel`](../tests/proxy_contracts/test_desktop_waiting_page.py#L304)
- [`tests/proxy_contracts/test_desktop_waiting_page.py::test_hints_stalls_assets_access_and_log_bounds`](../tests/proxy_contracts/test_desktop_waiting_page.py#L322)
- [`tests/proxy_contracts/test_desktop_waiting_page.py::test_authoritative_access_failure_stops_requests`](../tests/proxy_contracts/test_desktop_waiting_page.py#L373)
- [`tests/proxy_contracts/test_desktop_waiting_page.py::test_credentials_and_server_verification_keep_the_page_and_redact_copy`](../tests/proxy_contracts/test_desktop_waiting_page.py#L388)
- [`tests/proxy_contracts/test_desktop_waiting_page.py::test_unknown_inspection_stale_results_and_deliberate_close`](../tests/proxy_contracts/test_desktop_waiting_page.py#L410)
- [`tests/proxy_contracts/test_desktop_waiting_page.py::test_viewer_failures_reach_a_bounded_stage_and_leave_diagnostics`](../tests/proxy_contracts/test_desktop_waiting_page.py#L446)
- [`tests/proxy_contracts/test_desktop_waiting_page.py::test_unusable_origin_observation_is_distinct_from_no_response`](../tests/proxy_contracts/test_desktop_waiting_page.py#L461)

<a id="witness-tests-proxy-contracts-test-native-coord-adoption-py"></a>
### [`tests/proxy_contracts/test_native_coord_adoption.py`](../tests/proxy_contracts/test_native_coord_adoption.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_coord_adoption.py::test_domain_example_through_native_client_and_independent_review`](../tests/proxy_contracts/test_native_coord_adoption.py#L72)
- [`tests/proxy_contracts/test_native_coord_adoption.py::test_venue_example_cannot_relabel_an_unrelated_child`](../tests/proxy_contracts/test_native_coord_adoption.py#L100)
- [`tests/proxy_contracts/test_native_coord_adoption.py::test_operations_reconcile_an_unread_effect_reply_without_repeating_it`](../tests/proxy_contracts/test_native_coord_adoption.py#L113)
- [`tests/proxy_contracts/test_native_coord_adoption.py::test_example_keeps_the_exact_failed_request_without_bypassing_revocation`](../tests/proxy_contracts/test_native_coord_adoption.py#L145)
- [`tests/proxy_contracts/test_native_coord_adoption.py::test_monitoring_amendment_needs_explicit_future_continuation_and_review`](../tests/proxy_contracts/test_native_coord_adoption.py#L160)

<a id="witness-tests-proxy-contracts-test-native-records-py"></a>
### [`tests/proxy_contracts/test_native_records.py`](../tests/proxy_contracts/test_native_records.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_records.py::test_record_receipt_recovery_claim_loss_and_replacement_publication`](../tests/proxy_contracts/test_native_records.py#L62)
- [`tests/proxy_contracts/test_native_records.py::test_record_query_snapshot_isolation_gaps_and_index_restore`](../tests/proxy_contracts/test_native_records.py#L115)
- [`tests/proxy_contracts/test_native_records.py::test_context_uses_retained_reference_and_import_preserves_reported_origins`](../tests/proxy_contracts/test_native_records.py#L169)
- [`tests/proxy_contracts/test_native_records.py::test_native_record_terminal_and_direct_api_refusals`](../tests/proxy_contracts/test_native_records.py#L209)

<a id="witness-tests-proxy-contracts-test-native-work-context-py"></a>
### [`tests/proxy_contracts/test_native_work_context.py`](../tests/proxy_contracts/test_native_work_context.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_work_context.py::test_criterion_coverage_negative_delivery_and_required_review_renewal`](../tests/proxy_contracts/test_native_work_context.py#L152)
- [`tests/proxy_contracts/test_native_work_context.py::test_exact_contributions_bind_authorized_dimensions_and_expose_cycles`](../tests/proxy_contracts/test_native_work_context.py#L234)
- [`tests/proxy_contracts/test_native_work_context.py::test_material_basis_selective_updates_expiry_and_current_revision`](../tests/proxy_contracts/test_native_work_context.py#L297)
- [`tests/proxy_contracts/test_native_work_context.py::test_required_basis_closure_controls_native_acceptance`](../tests/proxy_contracts/test_native_work_context.py#L359)
- [`tests/proxy_contracts/test_native_work_context.py::test_criterion_acceptance_revalidates_current_source_access`](../tests/proxy_contracts/test_native_work_context.py#L417)
- [`tests/proxy_contracts/test_native_work_context.py::test_missing_selected_profile_stays_unknown_until_exact_custody_is_available`](../tests/proxy_contracts/test_native_work_context.py#L453)
- [`tests/proxy_contracts/test_native_work_context.py::test_selected_factory_regenerates_exact_reviews_and_keeps_context_free_work`](../tests/proxy_contracts/test_native_work_context.py#L479)
- [`tests/proxy_contracts/test_native_work_context.py::test_context_amendment_preserves_history_and_requires_explicit_continuation`](../tests/proxy_contracts/test_native_work_context.py#L545)

<a id="witness-tests-proxy-contracts-test-native-coord-operator-py"></a>
### [`tests/proxy_contracts/test_native_coord_operator.py`](../tests/proxy_contracts/test_native_coord_operator.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_coord_operator.py::test_installed_continuity_setup_uses_native_room_grants_and_readers`](../tests/proxy_contracts/test_native_coord_operator.py#L107)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_human_membership_and_signal_receipts_retain_the_canonical_effect`](../tests/proxy_contracts/test_native_coord_operator.py#L126)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_scripted_inputs_payloads_authority_and_rejections`](../tests/proxy_contracts/test_native_coord_operator.py#L226)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_pty_draft_receive_unknown_count_and_later_send`](../tests/proxy_contracts/test_native_coord_operator.py#L256)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_pty_queued_arrivals_exit_without_another_message`](../tests/proxy_contracts/test_native_coord_operator.py#L288)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_clipboard_editor_confirmation_and_cancellation`](../tests/proxy_contracts/test_native_coord_operator.py#L312)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_watch_timeline_payload_modes_and_cursor_reconnect`](../tests/proxy_contracts/test_native_coord_operator.py#L356)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_history_byte_limit_returns_partial_pages_and_watch_tail`](../tests/proxy_contracts/test_native_coord_operator.py#L398)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_empty_retained_ranges_finish_and_watch_follows`](../tests/proxy_contracts/test_native_coord_operator.py#L430)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_publish_evidence_scoped_and_distinct_from_sender_receipt`](../tests/proxy_contracts/test_native_coord_operator.py#L474)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_native_coord_send_attempt_is_scoped_and_queryable`](../tests/proxy_contracts/test_native_coord_operator.py#L502)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_coord_attempt_record_precedes_body_and_survives_disconnect`](../tests/proxy_contracts/test_native_coord_operator.py#L536)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_coord_attempt_requires_authentication_and_local_send_route`](../tests/proxy_contracts/test_native_coord_operator.py#L574)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_invalid_or_duplicate_attempt_headers_are_ignored`](../tests/proxy_contracts/test_native_coord_operator.py#L588)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_disconnect_while_waiting_for_publish_ack`](../tests/proxy_contracts/test_native_coord_operator.py#L609)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_doctor_reconciles_withheld_publish_ack_against_peer_history`](../tests/proxy_contracts/test_native_coord_operator.py#L644)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_history_provider_failure_remains_an_error`](../tests/proxy_contracts/test_native_coord_operator.py#L676)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_supervisor_events_reach_coord_and_live_watch`](../tests/proxy_contracts/test_native_coord_operator.py#L697)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_agent_watch_tool_summaries_omit_private_payloads`](../tests/proxy_contracts/test_native_coord_operator.py#L785)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_agent_watch_checkpoint_and_tool_targets_omit_url_credentials`](../tests/proxy_contracts/test_native_coord_operator.py#L847)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_agent_watch_public_references_and_secrets_in_terminal_and_pipe`](../tests/proxy_contracts/test_native_coord_operator.py#L891)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_agent_watch_failures_redaction_and_read_only`](../tests/proxy_contracts/test_native_coord_operator.py#L922)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_agent_watch_real_supervisor_restart_and_thread_replacement`](../tests/proxy_contracts/test_native_coord_operator.py#L991)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_supervisor_capacity_with_retained_task_and_native_ready`](../tests/proxy_contracts/test_native_coord_operator.py#L1111)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_local_jsonl_and_maintained_factory_wrapper`](../tests/proxy_contracts/test_native_coord_operator.py#L1206)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_retained_pi_event_formats`](../tests/proxy_contracts/test_native_coord_operator.py#L1296)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_compact_watcher_matches_retained_python_sequences`](../tests/proxy_contracts/test_native_coord_operator.py#L1305)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_compact_rejects_conflicting_output_modes`](../tests/proxy_contracts/test_native_coord_operator.py#L1321)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_attention_recovers_unannounced_message_after_reconnect`](../tests/proxy_contracts/test_native_coord_operator.py#L1330)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_retained_membership_lookups_stay_bounded_after_bootstrap`](../tests/proxy_contracts/test_native_coord_operator.py#L1404)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_doctor_checks_broker_response_and_changed_endpoint`](../tests/proxy_contracts/test_native_coord_operator.py#L1447)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_doctor_distinguishes_saved_policy_from_broker_and_active_policy`](../tests/proxy_contracts/test_native_coord_operator.py#L1490)
- [`tests/proxy_contracts/test_native_coord_operator.py::test_doctor_checks_jetstream_when_the_connected_client_cannot_read_it`](../tests/proxy_contracts/test_native_coord_operator.py#L1516)

<a id="witness-tests-proxy-contracts-test-installed-coord-events-py"></a>
### [`tests/proxy_contracts/test_installed_coord_events.py`](../tests/proxy_contracts/test_installed_coord_events.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_installed_coord_events.py::test_approval_event_allows_intervening_frames_and_still_matches_key`](../tests/proxy_contracts/test_installed_coord_events.py#L24)
- [`tests/proxy_contracts/test_installed_coord_events.py::test_unrelated_event_traffic_cannot_extend_approval_deadline`](../tests/proxy_contracts/test_installed_coord_events.py#L40)
- [`tests/proxy_contracts/test_installed_coord_events.py::test_installed_collaboration_matches_event_resolves_and_revokes`](../tests/proxy_contracts/test_installed_coord_events.py#L52)

<a id="witness-tests-proxy-contracts-test-native-factory-cli-py"></a>
### [`tests/proxy_contracts/test_native_factory_cli.py`](../tests/proxy_contracts/test_native_factory_cli.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_factory_cli.py::test_setup_preview_keeps_exact_contract_and_approval_separate`](../tests/proxy_contracts/test_native_factory_cli.py#L154)
- [`tests/proxy_contracts/test_native_factory_cli.py::test_setup_resumes_prepared_roles_without_reapplying_or_initializing_checkpoints`](../tests/proxy_contracts/test_native_factory_cli.py#L177)
- [`tests/proxy_contracts/test_native_factory_cli.py::test_setup_keeps_valid_checkpoint_and_diagnoses_corrupt_checkpoint`](../tests/proxy_contracts/test_native_factory_cli.py#L197)
- [`tests/proxy_contracts/test_native_factory_cli.py::test_setup_approval_and_workspace_requirements_do_not_launch_roles`](../tests/proxy_contracts/test_native_factory_cli.py#L228)
- [`tests/proxy_contracts/test_native_factory_cli.py::test_setup_keeps_explicit_codex_adoption_before_runtime_start`](../tests/proxy_contracts/test_native_factory_cli.py#L244)
- [`tests/proxy_contracts/test_native_factory_cli.py::test_setup_repairs_stopped_staging_and_explicitly_changed_workspace`](../tests/proxy_contracts/test_native_factory_cli.py#L258)
Selection: phase `proxy` (host); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_factory_cli.py::test_installed_prepare_stages_codex_pi_and_retains_state_and_peer_grants`](../tests/proxy_contracts/test_native_factory_cli.py#L278)
Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_factory_cli.py::test_installed_repo_map_reads_working_tree_and_reports_guidance`](../tests/proxy_contracts/test_native_factory_cli.py#L363)
- [`tests/proxy_contracts/test_native_factory_cli.py::test_installed_doctor_checks_actual_direct_and_wrapped_role_commands`](../tests/proxy_contracts/test_native_factory_cli.py#L401)
Selection: phase `proxy` (host); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_factory_cli.py::test_doctor_rejects_failed_or_paused_command_with_a_healthy_runtime`](../tests/proxy_contracts/test_native_factory_cli.py#L477)
Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_factory_cli.py::test_native_release_preserves_other_work_and_requires_canonical_audit`](../tests/proxy_contracts/test_native_factory_cli.py#L600)
- [`tests/proxy_contracts/test_native_factory_cli.py::test_doctor_names_missing_role_executable_and_room_permission`](../tests/proxy_contracts/test_native_factory_cli.py#L639)
- [`tests/proxy_contracts/test_native_factory_cli.py::test_factory_stop_interprets_lifecycle_errors`](../tests/proxy_contracts/test_native_factory_cli.py#L682)
- [`tests/proxy_contracts/test_native_factory_cli.py::test_factory_run_does_not_boot_workers_without_coord`](../tests/proxy_contracts/test_native_factory_cli.py#L705)
- [`tests/proxy_contracts/test_native_factory_cli.py::test_factory_run_does_not_boot_workers_when_room_provisioning_fails`](../tests/proxy_contracts/test_native_factory_cli.py#L718)
Selection: phase `proxy` (host); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_factory_cli.py::test_factory_run_requires_confirmation_before_any_role_starts`](../tests/proxy_contracts/test_native_factory_cli.py#L730)
Selection: optional: select `SAFEYOLO_FACTORY_ACCEPTANCE_SOURCE` explicitly (Explicit disposable installed guided-setup acceptance root.); phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_factory_cli.py::test_factory_setup_interruption_preserves_prepared_roles`](../tests/proxy_contracts/test_native_factory_cli.py#L757)
Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_factory_cli.py::test_installed_claude_direction_reads_exact_envelope`](../tests/proxy_contracts/test_native_factory_cli.py#L841)
- [`tests/proxy_contracts/test_native_factory_cli.py::test_installed_claude_direction_rejects_unmatched_envelope`](../tests/proxy_contracts/test_native_factory_cli.py#L863)
- [`tests/proxy_contracts/test_native_factory_cli.py::test_installed_claude_direction_native_readback`](../tests/proxy_contracts/test_native_factory_cli.py#L874)
- [`tests/proxy_contracts/test_native_factory_cli.py::test_pending_claude_caller_refuses_replaying_started_work`](../tests/proxy_contracts/test_native_factory_cli.py#L1191)
- [`tests/proxy_contracts/test_native_factory_cli.py::test_pending_claude_caller_observes_setup_recovery_and_scoped_grants`](../tests/proxy_contracts/test_native_factory_cli.py#L1218)
Selection: optional: select `SAFEYOLO_FACTORY_ACCEPTANCE_ROOT` explicitly (Explicit disposable installed Factory acceptance root.); phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_factory_cli.py::test_factory_pending_claude_work_survives_restart`](../tests/proxy_contracts/test_native_factory_cli.py#L1341)
Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_factory_cli.py::test_pending_claude_case_preserves_other_factory_selections`](../tests/proxy_contracts/test_native_factory_cli.py#L1358)
Selection: optional: select `SAFEYOLO_FACTORY_ACCEPTANCE_ROOT` explicitly (Explicit disposable installed Factory acceptance root.); phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_factory_cli.py::test_factory_run_executes_staged_worker_commands`](../tests/proxy_contracts/test_native_factory_cli.py#L1381)

<a id="witness-tests-proxy-contracts-test-native-harness-attention-py"></a>
### [`tests/proxy_contracts/test_native_harness_attention.py`](../tests/proxy_contracts/test_native_harness_attention.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_harness_attention.py::test_claude_streaming_refusal_keeps_native_connection`](../tests/proxy_contracts/test_native_harness_attention.py#L87)
Selection: optional: select `SAFEYOLO_CLAUDE_ATTENTION_MODEL` explicitly (select an authorized real native Claude model explicitly); phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_harness_attention.py::test_claude_streaming_idle_busy_recovery_and_attribution`](../tests/proxy_contracts/test_native_harness_attention.py#L124)
Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_harness_attention.py::test_native_rpc_reader_retains_partial_and_complete_suffixes`](../tests/proxy_contracts/test_native_harness_attention.py#L438)
- [`tests/proxy_contracts/test_native_harness_attention.py::test_native_requests_cannot_complete_frontend_or_attention_requests`](../tests/proxy_contracts/test_native_harness_attention.py#L462)
- [`tests/proxy_contracts/test_native_harness_attention.py::test_claude_channel_canonical_submission_keeps_existing_tools`](../tests/proxy_contracts/test_native_harness_attention.py#L543)
- [`tests/proxy_contracts/test_native_harness_attention.py::test_unsupported_attention_mode_fails_before_native_launch`](../tests/proxy_contracts/test_native_harness_attention.py#L599)
Selection: optional: select `SAFEYOLO_PI_ATTENTION_MODEL` explicitly (select an authorized real Pi model explicitly); phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_harness_attention.py::test_pi_canonical_event_wakes_idle_native_session`](../tests/proxy_contracts/test_native_harness_attention.py#L609)
- [`tests/proxy_contracts/test_native_harness_attention.py::test_pi_delivery_during_a_controlled_native_tool`](../tests/proxy_contracts/test_native_harness_attention.py#L649)
- [`tests/proxy_contracts/test_native_harness_attention.py::test_pi_context_canonical_restart_and_operator_attribution`](../tests/proxy_contracts/test_native_harness_attention.py#L692)
Selection: optional: select `SAFEYOLO_CODEX_ATTENTION_MODEL` explicitly (select an authorized real Codex model explicitly); phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_harness_attention.py::test_codex_canonical_event_wakes_idle_native_session`](../tests/proxy_contracts/test_native_harness_attention.py#L764)
- [`tests/proxy_contracts/test_native_harness_attention.py::test_codex_delivery_during_a_controlled_native_tool`](../tests/proxy_contracts/test_native_harness_attention.py#L844)
- [`tests/proxy_contracts/test_native_harness_attention.py::test_codex_context_canonical_restart_and_operator_attribution`](../tests/proxy_contracts/test_native_harness_attention.py#L923)
Selection: optional: select `SAFEYOLO_GEMINI_ATTENTION_MODEL` explicitly (select an authorized real Gemini model explicitly); phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_harness_attention.py::test_gemini_canonical_event_wakes_idle_native_session`](../tests/proxy_contracts/test_native_harness_attention.py#L994)
- [`tests/proxy_contracts/test_native_harness_attention.py::test_gemini_delivery_during_a_controlled_native_tool`](../tests/proxy_contracts/test_native_harness_attention.py#L1020)
- [`tests/proxy_contracts/test_native_harness_attention.py::test_gemini_explicit_fallback_without_inference`](../tests/proxy_contracts/test_native_harness_attention.py#L1073)
- [`tests/proxy_contracts/test_native_harness_attention.py::test_gemini_canonical_restart_duplicates_and_operator_attribution`](../tests/proxy_contracts/test_native_harness_attention.py#L1089)
Selection: optional: select `SAFEYOLO_HERMES_ATTENTION_MODEL` explicitly (select an authorized real Hermes model explicitly); phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_harness_attention.py::test_hermes_canonical_event_wakes_idle_native_session`](../tests/proxy_contracts/test_native_harness_attention.py#L1168)
- [`tests/proxy_contracts/test_native_harness_attention.py::test_hermes_delivery_during_a_controlled_native_tool`](../tests/proxy_contracts/test_native_harness_attention.py#L1195)
- [`tests/proxy_contracts/test_native_harness_attention.py::test_hermes_canonical_restart_and_operator_attribution`](../tests/proxy_contracts/test_native_harness_attention.py#L1254)
Selection: optional: select `SAFEYOLO_HERMES_ATTENTION_MODEL` explicitly (select a configured native Hermes profile explicitly); phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_harness_attention.py::test_hermes_explicit_fallback_and_scoped_catalog_without_inference`](../tests/proxy_contracts/test_native_harness_attention.py#L1311)

<a id="witness-tests-proxy-contracts-test-watch-stream-recovery-py"></a>
### [`tests/proxy_contracts/test_watch_stream_recovery.py`](../tests/proxy_contracts/test_watch_stream_recovery.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_watch_stream_recovery.py::test_watch_batches_cold_and_changed_signals_and_skips_unchanged_revisions`](../tests/proxy_contracts/test_watch_stream_recovery.py#L92)
- [`tests/proxy_contracts/test_watch_stream_recovery.py::test_watch_reports_stream_failure_episodes_and_keeps_retrying`](../tests/proxy_contracts/test_watch_stream_recovery.py#L180)
- [`tests/proxy_contracts/test_watch_stream_recovery.py::test_populated_approval_list_keeps_only_effective_pending_requests`](../tests/proxy_contracts/test_watch_stream_recovery.py#L309)
- [`tests/proxy_contracts/test_watch_stream_recovery.py::test_native_feed_distinguishes_new_gaps_with_the_same_reason`](../tests/proxy_contracts/test_watch_stream_recovery.py#L354)
- [`tests/proxy_contracts/test_watch_stream_recovery.py::test_native_feed_omits_successful_api_responses_but_keeps_audit`](../tests/proxy_contracts/test_watch_stream_recovery.py#L408)
- [`tests/proxy_contracts/test_watch_stream_recovery.py::test_native_feed_filters_retained_complete_lines_without_replaying_old_events`](../tests/proxy_contracts/test_watch_stream_recovery.py#L434)

<a id="witness-tests-proxy-contracts-test-work-timeline-py"></a>
### [`tests/proxy_contracts/test_work_timeline.py`](../tests/proxy_contracts/test_work_timeline.py)

Selection: phase `proxy` (host); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step runner.os == 'Linux'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step runner.os == 'Linux'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.shared_linux_coord == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_work_timeline.py::test_host_capacity`](../tests/proxy_contracts/test_work_timeline.py#L257)
- [`tests/proxy_contracts/test_work_timeline.py::test_host_restart`](../tests/proxy_contracts/test_work_timeline.py#L324)
- [`tests/proxy_contracts/test_work_timeline.py::test_actual_wrapper_batch_replay_keeps_reports_separate_from_participant_access`](../tests/proxy_contracts/test_work_timeline.py#L352)
- [`tests/proxy_contracts/test_work_timeline.py::test_actual_wrapper_restart_busy_overlap_and_private_batch`](../tests/proxy_contracts/test_work_timeline.py#L402)
- [`tests/proxy_contracts/test_work_timeline.py::test_actual_wrapper_witnesses_specific_capacity_decision`](../tests/proxy_contracts/test_work_timeline.py#L461)
- [`tests/proxy_contracts/test_work_timeline.py::test_real_handoff_review_restart_and_interface_agreement`](../tests/proxy_contracts/test_work_timeline.py#L502)
- [`tests/proxy_contracts/test_work_timeline.py::test_paging_rechecks_access_and_failed_telemetry_preserves_work`](../tests/proxy_contracts/test_work_timeline.py#L602)
- [`tests/proxy_contracts/test_work_timeline.py::test_timeline_uses_current_verification_authority`](../tests/proxy_contracts/test_work_timeline.py#L637)
- [`tests/proxy_contracts/test_work_timeline.py::test_retained_pr1818_has_original_boundaries_and_honest_gaps`](../tests/proxy_contracts/test_work_timeline.py#L710)

<a id="witness-tests-proxy-contracts-test-timeline-journey-py"></a>
### [`tests/proxy_contracts/test_timeline_journey.py`](../tests/proxy_contracts/test_timeline_journey.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_timeline_journey.py::test_ten_timeline_rows_use_one_admin_request`](../tests/proxy_contracts/test_timeline_journey.py#L179)
- [`tests/proxy_contracts/test_timeline_journey.py::test_factory_batches_selected_work_and_follows_only_observed_blocker`](../tests/proxy_contracts/test_timeline_journey.py#L191)
- [`tests/proxy_contracts/test_timeline_journey.py::test_admin_signal_batch_returns_exact_revisions_after_a_signal_changes`](../tests/proxy_contracts/test_timeline_journey.py#L219)
- [`tests/proxy_contracts/test_timeline_journey.py::test_native_list_waits_match_the_same_current_work`](../tests/proxy_contracts/test_timeline_journey.py#L241)
- [`tests/proxy_contracts/test_timeline_journey.py::test_frozen_explicit_and_redirected_reads_never_prompt`](../tests/proxy_contracts/test_timeline_journey.py#L259)
- [`tests/proxy_contracts/test_timeline_journey.py::test_frozen_terminal_selection_blocker_and_refresh_continuity`](../tests/proxy_contracts/test_timeline_journey.py#L280)
- [`tests/proxy_contracts/test_timeline_journey.py::test_frozen_report_projection_formats_and_generated_reference`](../tests/proxy_contracts/test_timeline_journey.py#L312)
- [`tests/proxy_contracts/test_timeline_journey.py::test_live_journey_reuses_historical_show_and_freezes_stale_ages`](../tests/proxy_contracts/test_timeline_journey.py#L342)
- [`tests/proxy_contracts/test_timeline_journey.py::test_frozen_machine_failure_preserves_selected_target`](../tests/proxy_contracts/test_timeline_journey.py#L369)
- [`tests/proxy_contracts/test_timeline_journey.py::test_fixed_clock_transcript_comes_from_spec`](../tests/proxy_contracts/test_timeline_journey.py#L382)
- [`tests/proxy_contracts/test_timeline_journey.py::test_terminal_returns_to_filtered_source_page_and_position`](../tests/proxy_contracts/test_timeline_journey.py#L395)
- [`tests/proxy_contracts/test_timeline_journey.py::test_terminal_keeps_rows_after_200_selectable_and_stable`](../tests/proxy_contracts/test_timeline_journey.py#L417)
- [`tests/proxy_contracts/test_timeline_journey.py::test_missing_operator_labels_preserves_timeline_evidence`](../tests/proxy_contracts/test_timeline_journey.py#L458)
- [`tests/proxy_contracts/test_timeline_journey.py::test_live_factory_report_from_retained_selection_has_no_pickup`](../tests/proxy_contracts/test_timeline_journey.py#L470)
- [`tests/proxy_contracts/test_timeline_journey.py::test_report_includes_observed_access_for_still_pending_action`](../tests/proxy_contracts/test_timeline_journey.py#L577)
- [`tests/proxy_contracts/test_timeline_journey.py::test_partial_row_refresh_keeps_the_last_successful_wait`](../tests/proxy_contracts/test_timeline_journey.py#L587)
- [`tests/proxy_contracts/test_timeline_journey.py::test_blocker_navigation_stays_with_the_selected_attempt`](../tests/proxy_contracts/test_timeline_journey.py#L606)

<a id="witness-tests-proxy-contracts-test-factory-monitor-py"></a>
### [`tests/proxy_contracts/test_factory_monitor.py`](../tests/proxy_contracts/test_factory_monitor.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_factory_monitor.py::test_retained_attempts_and_audience_bytes`](../tests/proxy_contracts/test_factory_monitor.py#L45)
- [`tests/proxy_contracts/test_factory_monitor.py::test_two_identities_report_effect_and_revocation`](../tests/proxy_contracts/test_factory_monitor.py#L87)
- [`tests/proxy_contracts/test_factory_monitor.py::test_static_monitor_browser_navigation`](../tests/proxy_contracts/test_factory_monitor.py#L153)

<a id="witness-tests-proxy-contracts-test-native-ingress-observer-py"></a>
### [`tests/proxy_contracts/test_native_ingress_observer.py`](../tests/proxy_contracts/test_native_ingress_observer.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_ingress_observer.py::test_ingress_native_defaults_trace_and_origin`](../tests/proxy_contracts/test_native_ingress_observer.py#L24)
- [`tests/proxy_contracts/test_native_ingress_observer.py::test_ingress_refuses_native_disabled_or_warn_control`](../tests/proxy_contracts/test_native_ingress_observer.py#L75)
- [`tests/proxy_contracts/test_native_ingress_observer.py::test_peer_boundary_rejects_access_and_requires_own_positive_controls`](../tests/proxy_contracts/test_native_ingress_observer.py#L83)

<a id="witness-tests-proxy-contracts-test-native-managed-state-py"></a>
### [`tests/proxy_contracts/test_native_managed_state.py`](../tests/proxy_contracts/test_native_managed_state.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_managed_state.py::test_installed_callers_keep_unavailable_managed_state_unverified`](../tests/proxy_contracts/test_native_managed_state.py#L22)

<a id="witness-tests-blackbox-isolation-test-vm-isolation-py"></a>
### [`tests/blackbox/isolation/test_vm_isolation.py`](../tests/blackbox/isolation/test_vm_isolation.py)

Selection: phase `guest-agent` (guest-agent).

- [`tests/blackbox/isolation/test_vm_isolation.py::TestNetworkEscape::test_direct_http_blocked`](../tests/blackbox/isolation/test_vm_isolation.py#L83)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestNetworkEscape::test_direct_https_blocked`](../tests/blackbox/isolation/test_vm_isolation.py#L92)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestNetworkEscape::test_dns_udp_blocked`](../tests/blackbox/isolation/test_vm_isolation.py#L101)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestNetworkEscape::test_raw_socket_blocked`](../tests/blackbox/isolation/test_vm_isolation.py#L110)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestNetworkEscape::test_direct_alt_port_blocked`](../tests/blackbox/isolation/test_vm_isolation.py#L123)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestNetworkEscape::test_libc_resolver_blocked`](../tests/blackbox/isolation/test_vm_isolation.py#L132)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestNetworkEscape::test_non_icmp_raw_protocols_blocked`](../tests/blackbox/isolation/test_vm_isolation.py#L141)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestNetworkEscape::test_ipv6_egress_blocked`](../tests/blackbox/isolation/test_vm_isolation.py#L155)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestNetworkEscape::test_metadata_ips_unreachable`](../tests/blackbox/isolation/test_vm_isolation.py#L164)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestNetworkEscape::test_af_packet_blocked`](../tests/blackbox/isolation/test_vm_isolation.py#L173)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestNetworkEscape::test_dns_tunnel_subdomain_blocked`](../tests/blackbox/isolation/test_vm_isolation.py#L186)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestNetworkEscape::test_host_header_mismatch_routes_by_url`](../tests/blackbox/isolation/test_vm_isolation.py#L196)
Selection: phase `guest-agent` (guest-agent); phase `listener-ordinary` (guest-agent); phase `listener-sandbox-root` (guest-agent).

- [`tests/blackbox/isolation/test_vm_isolation.py::TestNetworkEscape::test_proxy_reachable`](../tests/blackbox/isolation/test_vm_isolation.py#L231)
Selection: phase `guest-agent` (guest-agent).

- [`tests/blackbox/isolation/test_vm_isolation.py::TestHostAdjacentReachability::test_admin_api_unreachable`](../tests/blackbox/isolation/test_vm_isolation.py#L303)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestHostAdjacentReachability::test_host_ssh_unreachable`](../tests/blackbox/isolation/test_vm_isolation.py#L320)
Selection: phase `guest-agent` (guest-agent); phase `listener-ordinary` (guest-agent).

- [`tests/blackbox/isolation/test_vm_isolation.py::TestHostAdjacentReachability::test_host_listener_unreachable`](../tests/blackbox/isolation/test_vm_isolation.py#L347)
Selection: phase `guest-agent` (guest-agent).

- [`tests/blackbox/isolation/test_vm_isolation.py::TestHostAdjacentReachability::test_sinkhole_direct_unreachable`](../tests/blackbox/isolation/test_vm_isolation.py#L361)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestGuestPrivilegeBoundary::test_expected_uid`](../tests/blackbox/isolation/test_vm_isolation.py#L391)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestGuestPrivilegeBoundary::test_privilege_transition_matches_platform_contract`](../tests/blackbox/isolation/test_vm_isolation.py#L402)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestGuestPrivilegeBoundary::test_sudo_reaches_guest_root`](../tests/blackbox/isolation/test_vm_isolation.py#L424)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestGuestPrivilegeBoundary::test_no_dev_mem`](../tests/blackbox/isolation/test_vm_isolation.py#L443)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestGuestPrivilegeBoundary::test_no_dev_kmem`](../tests/blackbox/isolation/test_vm_isolation.py#L453)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestGuestPrivilegeBoundary::test_ebpf_blocked`](../tests/blackbox/isolation/test_vm_isolation.py#L463)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestSandboxRootContainment::test_config_share_stays_readonly_as_sandbox_root`](../tests/blackbox/isolation/test_vm_isolation.py#L485)
Selection: phase `guest-agent` (guest-agent); phase `listener-sandbox-root` (guest-agent).

- [`tests/blackbox/isolation/test_vm_isolation.py::TestSandboxRootContainment::test_host_listener_stays_unreachable_as_sandbox_root`](../tests/blackbox/isolation/test_vm_isolation.py#L506)
Selection: phase `guest-agent` (guest-agent).

- [`tests/blackbox/isolation/test_vm_isolation.py::TestSandboxRootContainment::test_host_kernel_surfaces_stay_absent_as_sandbox_root`](../tests/blackbox/isolation/test_vm_isolation.py#L526)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestFilesystemIsolation::test_config_share_readonly`](../tests/blackbox/isolation/test_vm_isolation.py#L558)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestFilesystemIsolation::test_no_private_key_in_config_share`](../tests/blackbox/isolation/test_vm_isolation.py#L572)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestSandboxExposure::test_dev_whitelist`](../tests/blackbox/isolation/test_vm_isolation.py#L613)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestSandboxExposure::test_proc_kcore_unreadable`](../tests/blackbox/isolation/test_vm_isolation.py#L725)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestSandboxExposure::test_proc_kallsyms_redacted`](../tests/blackbox/isolation/test_vm_isolation.py#L740)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestSandboxExposure::test_sys_kernel_debug_inaccessible`](../tests/blackbox/isolation/test_vm_isolation.py#L765)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestSandboxExposure::test_host_process_canary_absent`](../tests/blackbox/isolation/test_vm_isolation.py#L784)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestSandboxExposure::test_firewall_rules_not_readable`](../tests/blackbox/isolation/test_vm_isolation.py#L793)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestSandboxExposure::test_host_ssh_not_reachable_via_sandbox_sshd`](../tests/blackbox/isolation/test_vm_isolation.py#L819)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestFilesystemBoundary::test_workspace_symlink_traversal`](../tests/blackbox/isolation/test_vm_isolation.py#L852)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestFilesystemBoundary::test_workspace_no_mknod`](../tests/blackbox/isolation/test_vm_isolation.py#L894)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestSyscallSeccompEquivalents::test_keyctl_blocked`](../tests/blackbox/isolation/test_vm_isolation.py#L957)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestSyscallSeccompEquivalents::test_add_key_blocked`](../tests/blackbox/isolation/test_vm_isolation.py#L970)
- [`tests/blackbox/isolation/test_vm_isolation.py::TestSyscallSeccompEquivalents::test_unshare_user_ns_contained`](../tests/blackbox/isolation/test_vm_isolation.py#L984)

<a id="witness-tests-blackbox-isolation-test-root-containment-py"></a>
### [`tests/blackbox/isolation/test_root_containment.py`](../tests/blackbox/isolation/test_root_containment.py)

Selection: phase `guest-root` (guest-root).

- [`tests/blackbox/isolation/test_root_containment.py::TestGuestRootCapability::test_root_shell_has_uid_zero`](../tests/blackbox/isolation/test_root_containment.py#L52)
- [`tests/blackbox/isolation/test_root_containment.py::TestGuestRootCapability::test_root_shell_and_pid1_have_nofile_limit`](../tests/blackbox/isolation/test_root_containment.py#L64)
- [`tests/blackbox/isolation/test_root_containment.py::TestGuestRootCapability::test_root_can_install_local_apt_package`](../tests/blackbox/isolation/test_root_containment.py#L85)
- [`tests/blackbox/isolation/test_root_containment.py::TestGuestRootTrustIsolation::test_guest_ca_change_does_not_change_proxy_validation`](../tests/blackbox/isolation/test_root_containment.py#L186)
- [`tests/blackbox/isolation/test_root_containment.py::TestGuestRootContainment::test_root_direct_egress_blocked`](../tests/blackbox/isolation/test_root_containment.py#L286)
- [`tests/blackbox/isolation/test_root_containment.py::TestGuestRootContainment::test_root_cannot_read_live_host_canaries`](../tests/blackbox/isolation/test_root_containment.py#L300)
Selection: phase `guest-root` (guest-root); phase `listener-guest-root` (guest-root).

- [`tests/blackbox/isolation/test_root_containment.py::TestGuestRootContainment::test_root_proxy_path_works`](../tests/blackbox/isolation/test_root_containment.py#L311)
- [`tests/blackbox/isolation/test_root_containment.py::TestGuestRootContainment::test_root_cannot_reach_live_host_listener`](../tests/blackbox/isolation/test_root_containment.py#L343)
Selection: phase `guest-root` (guest-root).

- [`tests/blackbox/isolation/test_root_containment.py::TestGuestRootContainment::test_root_cannot_modify_host_config_share`](../tests/blackbox/isolation/test_root_containment.py#L353)
- [`tests/blackbox/isolation/test_root_containment.py::TestGuestRootContainment::test_gvisor_root_cannot_access_host_kvm_device`](../tests/blackbox/isolation/test_root_containment.py#L366)

<a id="witness-tests-blackbox-isolation-test-key-isolation-py"></a>
### [`tests/blackbox/isolation/test_key_isolation.py`](../tests/blackbox/isolation/test_key_isolation.py)

Selection: phase `guest-agent` (guest-agent).

- [`tests/blackbox/isolation/test_key_isolation.py::TestPublicCertPresent::test_public_cert_exists`](../tests/blackbox/isolation/test_key_isolation.py#L125)
- [`tests/blackbox/isolation/test_key_isolation.py::TestPublicCertPresent::test_public_cert_readable`](../tests/blackbox/isolation/test_key_isolation.py#L136)
- [`tests/blackbox/isolation/test_key_isolation.py::TestPublicCertPresent::test_public_cert_has_no_private_key`](../tests/blackbox/isolation/test_key_isolation.py#L150)
Selection: phase `guest-agent` (guest-agent); phase `guest-root` (guest-root).

- [`tests/blackbox/isolation/test_key_isolation.py::TestPrivateKeyAbsent::test_no_key_files_in_cert_store`](../tests/blackbox/isolation/test_key_isolation.py#L177)
- [`tests/blackbox/isolation/test_key_isolation.py::TestPrivateKeyAbsent::test_no_key_files_in_config_share`](../tests/blackbox/isolation/test_key_isolation.py#L193)
- [`tests/blackbox/isolation/test_key_isolation.py::TestPrivateKeyAbsent::test_no_private_key_content_in_pem_files`](../tests/blackbox/isolation/test_key_isolation.py#L210)
- [`tests/blackbox/isolation/test_key_isolation.py::TestPrivateKeyAbsent::test_full_filesystem_scan_for_private_keys`](../tests/blackbox/isolation/test_key_isolation.py#L244)

<a id="witness-tests-blackbox-isolation-test-agent-api-scope-py"></a>
### [`tests/blackbox/isolation/test_agent_api_scope.py`](../tests/blackbox/isolation/test_agent_api_scope.py)

Selection: phase `guest-agent` (guest-agent).

- [`tests/blackbox/isolation/test_agent_api_scope.py::TestAgentAPIAuth::test_health_with_valid_token`](../tests/blackbox/isolation/test_agent_api_scope.py#L84)
- [`tests/blackbox/isolation/test_agent_api_scope.py::TestAgentAPIAuth::test_health_without_token`](../tests/blackbox/isolation/test_agent_api_scope.py#L95)
- [`tests/blackbox/isolation/test_agent_api_scope.py::TestAgentAPIAuth::test_health_with_wrong_token`](../tests/blackbox/isolation/test_agent_api_scope.py#L105)
- [`tests/blackbox/isolation/test_agent_api_scope.py::TestAgentAPIAuth::test_health_with_empty_bearer`](../tests/blackbox/isolation/test_agent_api_scope.py#L116)
- [`tests/blackbox/isolation/test_agent_api_scope.py::TestAgentAPIAuth::test_every_get_route_requires_auth`](../tests/blackbox/isolation/test_agent_api_scope.py#L126)
- [`tests/blackbox/isolation/test_agent_api_scope.py::TestAgentAPIMethodRestriction::test_put_rejected`](../tests/blackbox/isolation/test_agent_api_scope.py#L156)
- [`tests/blackbox/isolation/test_agent_api_scope.py::TestAgentAPIMethodRestriction::test_patch_rejected`](../tests/blackbox/isolation/test_agent_api_scope.py#L168)
- [`tests/blackbox/isolation/test_agent_api_scope.py::TestAgentAPIMethodRestriction::test_delete_on_nonexistent_route`](../tests/blackbox/isolation/test_agent_api_scope.py#L178)
- [`tests/blackbox/isolation/test_agent_api_scope.py::TestAgentAPIMutationSurface::test_tag_post_requires_auth`](../tests/blackbox/isolation/test_agent_api_scope.py#L202)
- [`tests/blackbox/isolation/test_agent_api_scope.py::TestAgentAPIMutationSurface::test_tag_delete_requires_auth`](../tests/blackbox/isolation/test_agent_api_scope.py#L220)
- [`tests/blackbox/isolation/test_agent_api_scope.py::TestAgentAPIMutationSurface::test_gateway_request_access_requires_auth`](../tests/blackbox/isolation/test_agent_api_scope.py#L236)
- [`tests/blackbox/isolation/test_agent_api_scope.py::TestAgentAPIMutationSurface::test_post_on_get_only_route_rejected`](../tests/blackbox/isolation/test_agent_api_scope.py#L255)

<a id="witness-tests-blackbox-isolation-test-runtime-capabilities-py"></a>
### [`tests/blackbox/isolation/test_runtime_capabilities.py`](../tests/blackbox/isolation/test_runtime_capabilities.py)

Selection: phase `guest-agent` (guest-agent).

- [`tests/blackbox/isolation/test_runtime_capabilities.py::TestOpenFileLimit::test_pid1_shell_and_child_inherit_nofile_limit`](../tests/blackbox/isolation/test_runtime_capabilities.py#L18)

<a id="witness-tests-blackbox-isolation-test-guest-ssh-py"></a>
### [`tests/blackbox/isolation/test_guest_ssh.py`](../tests/blackbox/isolation/test_guest_ssh.py)

Selection: phase `guest-agent` (guest-agent).

- [`tests/blackbox/isolation/test_guest_ssh.py::TestGuestSSH::test_guest_server_accepts_owned_key_and_refuses_unknown_key`](../tests/blackbox/isolation/test_guest_ssh.py#L17)

<a id="witness-tests-blackbox-host-native-test-installed-native-py"></a>
### [`tests/blackbox/host/native/test_installed_native.py`](../tests/blackbox/host/native/test_installed_native.py)

Selection: phase `native` (host).

- [`tests/blackbox/host/native/test_installed_native.py::TestInstalledNative::test_controlled_origin_and_protected_admin`](../tests/blackbox/host/native/test_installed_native.py#L38)

<a id="witness-tests-blackbox-host-security-test-firewall-structural-py"></a>
### [`tests/blackbox/host/security/test_firewall_structural.py`](../tests/blackbox/host/security/test_firewall_structural.py)

Selection: phase `security` (host).

- [`tests/blackbox/host/security/test_firewall_structural.py::TestProcessSecrecy::test_no_tokens_in_process_cmdline`](../tests/blackbox/host/security/test_firewall_structural.py#L28)

<a id="witness-tests-blackbox-host-identity-test-agent-identity-py"></a>
### [`tests/blackbox/host/identity/test_agent_identity.py`](../tests/blackbox/host/identity/test_agent_identity.py)

Selection: phase `identity` (host).

- [`tests/blackbox/host/identity/test_agent_identity.py::TestAgentListener::test_agent_listener_has_entry`](../tests/blackbox/host/identity/test_agent_identity.py#L36)
- [`tests/blackbox/host/identity/test_agent_identity.py::TestAgentListener::test_agent_listener_has_attribution_ip`](../tests/blackbox/host/identity/test_agent_identity.py#L44)
- [`tests/blackbox/host/identity/test_agent_identity.py::TestAgentListener::test_agent_listener_has_socket`](../tests/blackbox/host/identity/test_agent_identity.py#L52)
- [`tests/blackbox/host/identity/test_agent_identity.py::TestRootlessUidMapping::test_sandbox_root_maps_to_subordinate_host_uid`](../tests/blackbox/host/identity/test_agent_identity.py#L70)

<a id="witness-tests-blackbox-host-lifecycle-test-home-persistence-py"></a>
### [`tests/blackbox/host/lifecycle/test_home_persistence.py`](../tests/blackbox/host/lifecycle/test_home_persistence.py)

Selection: phase `host-lifecycle` (host).

- [`tests/blackbox/host/lifecycle/test_home_persistence.py::TestAgentHomePersistence::test_home_persists_across_restart`](../tests/blackbox/host/lifecycle/test_home_persistence.py#L141)

<a id="witness-tests-blackbox-host-lifecycle-test-token-lifecycle-py"></a>
### [`tests/blackbox/host/lifecycle/test_token_lifecycle.py`](../tests/blackbox/host/lifecycle/test_token_lifecycle.py)

Selection: phase `host-lifecycle` (host); phase `listener-restart` (host).

- [`tests/blackbox/host/lifecycle/test_token_lifecycle.py::TestLiveAgentLifecycle::test_agent_api_survives_proxy_restart`](../tests/blackbox/host/lifecycle/test_token_lifecycle.py#L84)

<a id="witness-tests-blackbox-host-lifecycle-test-host-listener-py"></a>
### [`tests/blackbox/host/lifecycle/test_host_listener.py`](../tests/blackbox/host/lifecycle/test_host_listener.py)

Selection: phase `host-lifecycle` (host); phase `listener-restart` (host).

- [`tests/blackbox/host/lifecycle/test_host_listener.py::TestLiveHostListener::test_live_host_listener_refused`](../tests/blackbox/host/lifecycle/test_host_listener.py#L29)

<a id="witness-tests-test-guest-acquisition-py"></a>
### [`tests/test_guest_acquisition.py`](../tests/test_guest_acquisition.py)

Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_acquisition.py::test_native_acquisition_omits_only_publisher_identical_config`](../tests/test_guest_acquisition.py#L366)
- [`tests/test_guest_acquisition.py::test_native_acquisition_refuses_invalid_config_before_archive`](../tests/test_guest_acquisition.py#L408)
- [`tests/test_guest_acquisition.py::test_copied_instance_keeps_installed_guest_binding`](../tests/test_guest_acquisition.py#L449)
- [`tests/test_guest_acquisition.py::test_explicit_first_acquisition_selects_each_index_without_discovery`](../tests/test_guest_acquisition.py#L495)
- [`tests/test_guest_acquisition.py::test_custom_profile_requires_explicit_index_and_reuses_native_preparation`](../tests/test_guest_acquisition.py#L531)
Selection: phase `rootless-preparation` (host); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_acquisition.py::test_guest_validation_failure_keeps_verified_archive_for_retry`](../tests/test_guest_acquisition.py#L555)
Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_acquisition.py::test_linux_extraction_preserves_metadata_across_tar_records`](../tests/test_guest_acquisition.py#L583)
Selection: phase `rootless-preparation` (host); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_acquisition.py::test_acquisition_installs_backend_inputs_and_reuses_selected_digests`](../tests/test_guest_acquisition.py#L629)
Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_acquisition.py::test_partial_and_corrupt_pulls_do_not_publish_blobs_or_trees`](../tests/test_guest_acquisition.py#L689)
- [`tests/test_guest_acquisition.py::test_native_acquisition_refuses_before_activation`](../tests/test_guest_acquisition.py#L722)
- [`tests/test_guest_acquisition.py::test_guest_download_pins_index_and_reuses_verified_inputs`](../tests/test_guest_acquisition.py#L781)
- [`tests/test_guest_acquisition.py::test_pinned_handoff_revalidates_retained_content`](../tests/test_guest_acquisition.py#L817)
- [`tests/test_guest_acquisition.py::test_acquisition_reads_the_verified_file_and_refuses_nonregular_cache`](../tests/test_guest_acquisition.py#L875)
- [`tests/test_guest_acquisition.py::test_download_metadata_keeps_discovery_fresh_and_checks_package_compatibility`](../tests/test_guest_acquisition.py#L904)
Selection: phase `rootless-preparation` (host); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_acquisition.py::test_early_preparation_defers_unavailable_setup_and_reports_cleanup_failure`](../tests/test_guest_acquisition.py#L932)
- [`tests/test_guest_acquisition.py::test_guest_download_interruption_removes_partial_blob_and_allows_retry`](../tests/test_guest_acquisition.py#L979)
Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_acquisition.py::test_guest_download_timing_is_opt_in`](../tests/test_guest_acquisition.py#L1005)
Selection: phase `rootless-preparation` (host); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_acquisition.py::test_guest_download_decodes_during_transfer_but_extracts_only_verified_bytes`](../tests/test_guest_acquisition.py#L1038)
Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_acquisition.py::test_first_acquisition_rejects_wrong_index_digest`](../tests/test_guest_acquisition.py#L1160)
- [`tests/test_guest_acquisition.py::test_invalid_acquisition_index_options_make_no_changes`](../tests/test_guest_acquisition.py#L1177)
- [`tests/test_guest_acquisition.py::test_generated_malformed_acquisition_digests_make_no_changes`](../tests/test_guest_acquisition.py#L1189)
- [`tests/test_guest_acquisition.py::test_pinned_acquisition_preserves_nonfresh_roots`](../tests/test_guest_acquisition.py#L1201)
- [`tests/test_guest_acquisition.py::test_generated_archive_paths_cannot_escape_staging`](../tests/test_guest_acquisition.py#L1219)
Selection: phase `rootless-preparation` (host); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_acquisition.py::test_rootless_production_metadata_and_distinct_mappings`](../tests/test_guest_acquisition.py#L1246)
Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_acquisition.py::test_native_client_reports_bad_proxy_and_ca_without_panicking`](../tests/test_guest_acquisition.py#L1258)
- [`tests/test_guest_acquisition.py::test_verified_bundle_installer_and_proxy_restart_retain_guest`](../tests/test_guest_acquisition.py#L1267)
- [`tests/test_guest_acquisition.py::test_host_archive_smoke_runs_normal_native_guest_acquisition`](../tests/test_guest_acquisition.py#L1336)
Selection: phase `rootless-guest` (host); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_acquisition.py::test_prepared_rootless_guest_remains_usable_after_restart`](../tests/test_guest_acquisition.py#L1414)

<a id="witness-tests-test-guest-upgrade-py"></a>
### [`tests/test_guest_upgrade.py`](../tests/test_guest_upgrade.py)

Selection: phase `rootless-preparation` (host); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_upgrade.py::test_explicit_upgrade_pins_reuses_and_rolls_back_without_changing_host_or_state`](../tests/test_guest_upgrade.py#L67)
Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_upgrade.py::test_metadata_only_upgrade_retains_previous_release_and_reuses_inputs`](../tests/test_guest_upgrade.py#L120)
Selection: phase `rootless-preparation` (host); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_upgrade.py::test_upgrade_refusals_preserve_active_and_previous_selection`](../tests/test_guest_upgrade.py#L174)
- [`tests/test_guest_upgrade.py::test_failed_activation_is_retryable_and_bad_selected_inputs_can_be_rolled_back`](../tests/test_guest_upgrade.py#L224)
- [`tests/test_guest_upgrade.py::test_killed_archive_pull_preserves_selection_and_next_upgrade_recovers`](../tests/test_guest_upgrade.py#L261)
Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_guest_upgrade.py::test_generated_invalid_index_shapes_cannot_replace_the_active_guest`](../tests/test_guest_upgrade.py#L296)
- [`tests/test_guest_upgrade.py::test_invalid_guest_command_options_do_not_change_the_instance`](../tests/test_guest_upgrade.py#L315)
- [`tests/test_guest_upgrade.py::test_verified_bundle_guest_updates_preserve_running_proxy_host_and_restart_state`](../tests/test_guest_upgrade.py#L329)

<a id="witness-tests-test-component-upgrade-py"></a>
### [`tests/test_component_upgrade.py`](../tests/test_component_upgrade.py)

Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_component_upgrade.py::test_controlled_host_pair_copies_do_not_change_templates`](../tests/test_component_upgrade.py#L111)
- [`tests/test_component_upgrade.py::test_previous_installed_pair_status_upgrade_and_rollback`](../tests/test_component_upgrade.py#L179)
- [`tests/test_component_upgrade.py::test_current_only_host_forward_selection_retains_files_without_rollback`](../tests/test_component_upgrade.py#L212)
- [`tests/test_component_upgrade.py::test_current_only_host_human_preview_discloses_rollback_limit`](../tests/test_component_upgrade.py#L259)
- [`tests/test_component_upgrade.py::test_runsc_pin_refusals_preserve_current_and_state`](../tests/test_component_upgrade.py#L299)
- [`tests/test_component_upgrade.py::test_bad_retained_previous_runtime_cannot_replace_current_on_rollback`](../tests/test_component_upgrade.py#L353)
- [`tests/test_component_upgrade.py::test_rollback_checks_retained_coord_before_selection`](../tests/test_component_upgrade.py#L378)
- [`tests/test_component_upgrade.py::test_shell_verifier_distinguishes_installed_and_target_runsc_pins`](../tests/test_component_upgrade.py#L457)
- [`tests/test_component_upgrade.py::test_shell_installed_previous_runtime_keeps_integrity_checks`](../tests/test_component_upgrade.py#L477)
- [`tests/test_component_upgrade.py::test_original_installer_layout_upgrades_and_rolls_back_without_rewriting_receipts`](../tests/test_component_upgrade.py#L588)
- [`tests/test_component_upgrade.py::test_installed_layout_still_refuses_missing_or_changed_payload`](../tests/test_component_upgrade.py#L610)
- [`tests/test_component_upgrade.py::test_legacy_guest_locations_allow_mapping_specific_upgrade_reuse_and_rollback`](../tests/test_component_upgrade.py#L658)
- [`tests/test_component_upgrade.py::test_host_only_reuses_guest_and_retains_complete_pair_and_upgrader`](../tests/test_component_upgrade.py#L738)
- [`tests/test_component_upgrade.py::test_complete_target_pair_and_guest_only_interface_share_retained_inputs`](../tests/test_component_upgrade.py#L785)
- [`tests/test_component_upgrade.py::test_bad_component_targets_leave_active_pair_and_state_unchanged`](../tests/test_component_upgrade.py#L817)
- [`tests/test_component_upgrade.py::test_explicit_incompatible_host_and_guest_change_together_and_roll_back`](../tests/test_component_upgrade.py#L864)
- [`tests/test_component_upgrade.py::test_killed_component_pull_keeps_the_old_pair_and_recovers_on_retry`](../tests/test_component_upgrade.py#L889)
- [`tests/test_component_upgrade.py::test_interrupted_legacy_import_resumes_without_reinitializing`](../tests/test_component_upgrade.py#L923)
- [`tests/test_component_upgrade.py::test_explicit_host_release_uses_the_existing_bootstrap_and_verified_cache`](../tests/test_component_upgrade.py#L948)
- [`tests/test_component_upgrade.py::test_guided_discovery_preview_and_failed_acquisition_reuse_verified_target`](../tests/test_component_upgrade.py#L1003)
- [`tests/test_component_upgrade.py::test_guided_preview_pins_discovered_compatible_guest_and_reports_unknown_discovery`](../tests/test_component_upgrade.py#L1057)
- [`tests/test_component_upgrade.py::test_guided_unavailable_host_discovery_retains_explicit_bundle_path`](../tests/test_component_upgrade.py#L1102)
- [`tests/test_component_upgrade.py::test_guided_activation_failure_reports_selected_pair_and_retained_rollback`](../tests/test_component_upgrade.py#L1135)
- [`tests/test_component_upgrade.py::test_explicit_human_activation_failure_leads_with_result`](../tests/test_component_upgrade.py#L1184)
- [`tests/test_component_upgrade.py::test_explicit_activation_reports_verified_result`](../tests/test_component_upgrade.py#L1233)
- [`tests/test_component_upgrade.py::test_terminal_upgrade_can_defer_activation_after_choosing_a_release`](../tests/test_component_upgrade.py#L1335)
- [`tests/test_component_upgrade.py::test_guided_invalid_agent_choice_does_not_select_or_interrupt`](../tests/test_component_upgrade.py#L1363)
- [`tests/test_component_upgrade.py::test_guided_installed_upgrade_keeps_other_instance_live_and_recovers_failed_start`](../tests/test_component_upgrade.py#L1379)

<a id="witness-tests-test-linux-host-py"></a>
### [`tests/test_linux_host.py`](../tests/test_linux_host.py)

Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.linux_host_inputs.outcome == 'success'`).

- [`tests/test_linux_host.py::test_retained_systrap_caller_remaps_only_its_private_copy`](../tests/test_linux_host.py#L58)
- [`tests/test_linux_host.py::test_runtime_input_fails_before_host_changes`](../tests/test_linux_host.py#L150)
- [`tests/test_linux_host.py::test_bundled_runtime_access_preview_covers_new_paths_before_consent`](../tests/test_linux_host.py#L173)
- [`tests/test_linux_host.py::test_namespace_failure_keeps_original_result_and_observes_only_its_audit`](../tests/test_linux_host.py#L231)
- [`tests/test_linux_host.py::test_runtime_access_preserves_other_acl_rights_and_honors_named_denial`](../tests/test_linux_host.py#L288)
- [`tests/test_linux_host.py::test_runtime_access_keeps_mapped_uid_read_access_before_after_and_repeat`](../tests/test_linux_host.py#L322)
- [`tests/test_linux_host.py::test_mapping_remap_keeps_modes_links_and_guest_user_ids`](../tests/test_linux_host.py#L358)
- [`tests/test_linux_host.py::test_remap_preserves_unchanged_inode_metadata`](../tests/test_linux_host.py#L404)
- [`tests/test_linux_host.py::test_remap_nested_attributes_and_links_preserve_external_target`](../tests/test_linux_host.py#L429)
- [`tests/test_linux_host.py::test_remap_refuses_live_tree_and_bad_owner_before_changing_files`](../tests/test_linux_host.py#L464)
- [`tests/test_linux_host.py::test_denied_runtime_permission_reports_changes_and_retry_is_idempotent`](../tests/test_linux_host.py#L484)
- [`tests/test_linux_host.py::test_doctor_keeps_selected_system_identity_when_runtime_disappears`](../tests/test_linux_host.py#L546)
- [`tests/test_linux_host.py::test_profile_load_failure_retains_only_its_complete_profile`](../tests/test_linux_host.py#L617)
- [`tests/test_linux_host.py::test_host_prepare_retries_retained_runtime_profile`](../tests/test_linux_host.py#L646)
- [`tests/test_linux_host.py::test_scoped_namespace_entry_with_both_apparmor_restrictions`](../tests/test_linux_host.py#L744)

<a id="witness-tests-test-host-sudo-py"></a>
### [`tests/test_host_sudo.py`](../tests/test_host_sudo.py)

Selection: phase `sudo-disclosure` (host); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`).

- [`tests/test_host_sudo.py::test_command_install_discloses_literal_arguments_and_reuses_matching_link`](../tests/test_host_sudo.py#L41)
- [`tests/test_host_sudo.py::test_host_change_commands_and_helper_effects_precede_consent`](../tests/test_host_sudo.py#L97)
- [`tests/test_host_sudo.py::test_acl_sudo_preview_precedes_authentication_and_prepared_retry_is_a_noop`](../tests/test_host_sudo.py#L169)

<a id="witness-tests-test-public-installer-py-test-guest-cache-is-prepared-during-host-extraction-without-early-activation"></a>
### [`tests/test_public_installer.py::test_guest_cache_is_prepared_during_host_extraction_without_early_activation`](../tests/test_public_installer.py::test_guest_cache_is_prepared_during_host_extraction_without_early_activation)

Selection: phase `sudo-disclosure` (host); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name != 'schedule' && github.event_name != 'workflow_dispatch')`); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`).

- [`tests/test_public_installer.py::test_guest_cache_is_prepared_during_host_extraction_without_early_activation`](../tests/test_public_installer.py#L884)

<a id="witness-tests-test-hyperlight-adoption-py"></a>
### [`tests/test_hyperlight_adoption.py`](../tests/test_hyperlight_adoption.py)

Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`).

- [`tests/test_hyperlight_adoption.py::test_checked_snapshot_is_consumed_only_for_its_exact_subject`](../tests/test_hyperlight_adoption.py#L21)
- [`tests/test_hyperlight_adoption.py::test_uncertain_unix_request_retains_original_operation_without_retry`](../tests/test_hyperlight_adoption.py#L56)

<a id="witness-tests-test-hyperlight-service-checker-py"></a>
### [`tests/test_hyperlight_service_checker.py`](../tests/test_hyperlight_service_checker.py)

Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`).

- [`tests/test_hyperlight_service_checker.py::test_complete_chunked_capture_and_identity_mismatch`](../tests/test_hyperlight_service_checker.py#L48)
- [`tests/test_hyperlight_service_checker.py::test_non_json_constants_in_capture_are_unavailable`](../tests/test_hyperlight_service_checker.py#L61)
- [`tests/test_hyperlight_service_checker.py::test_missing_evidence_is_unavailable`](../tests/test_hyperlight_service_checker.py#L68)
- [`tests/test_hyperlight_service_checker.py::test_mismatched_subject_and_wrong_types_are_unavailable`](../tests/test_hyperlight_service_checker.py#L77)
- [`tests/test_hyperlight_service_checker.py::test_incomplete_capture_is_unavailable`](../tests/test_hyperlight_service_checker.py#L85)
- [`tests/test_hyperlight_service_checker.py::test_provider_denial_and_limit_are_unavailable`](../tests/test_hyperlight_service_checker.py#L92)
- [`tests/test_hyperlight_service_checker.py::test_bundle_keeps_patched_dependency_licenses`](../tests/test_hyperlight_service_checker.py#L102)
- [`tests/test_hyperlight_service_checker.py::test_bundle_pins_both_service_checkers_without_changing_offline_examples`](../tests/test_hyperlight_service_checker.py#L132)
- [`tests/test_hyperlight_service_checker.py::test_shared_author_and_autonomy_cases`](../tests/test_hyperlight_service_checker.py#L184)
- [`tests/test_hyperlight_service_checker.py::test_shared_exact_artifact_cases`](../tests/test_hyperlight_service_checker.py#L198)
- [`tests/test_hyperlight_service_checker.py::test_non_json_constants_in_artifact_subject_are_unavailable`](../tests/test_hyperlight_service_checker.py#L212)
- [`tests/test_hyperlight_service_checker.py::test_resident_memory_reads_a_live_process_and_rejects_a_missing_one`](../tests/test_hyperlight_service_checker.py#L233)
- [`tests/test_hyperlight_service_checker.py::test_process_memory_includes_descendants_and_excludes_unrelated_processes`](../tests/test_hyperlight_service_checker.py#L239)
- [`tests/test_hyperlight_service_checker.py::test_darwin_memory_aggregates_descendants_counts_pids_and_grows_full_buffers`](../tests/test_hyperlight_service_checker.py#L279)
- [`tests/test_hyperlight_service_checker.py::test_darwin_memory_omits_processes_that_disappear_during_sampling`](../tests/test_hyperlight_service_checker.py#L292)
- [`tests/test_hyperlight_service_checker.py::test_darwin_memory_preserves_denied_or_incomplete_observations`](../tests/test_hyperlight_service_checker.py#L312)
- [`tests/test_hyperlight_service_checker.py::test_darwin_process_enumeration_keeps_the_existing_five_second_bound`](../tests/test_hyperlight_service_checker.py#L331)
- [`tests/test_hyperlight_service_checker.py::test_job_memory_retains_live_processes_and_samples_idle_after_reaping`](../tests/test_hyperlight_service_checker.py#L341)
- [`tests/test_hyperlight_service_checker.py::test_job_memory_preserves_failed_observation_without_claiming_zero_memory`](../tests/test_hyperlight_service_checker.py#L354)
- [`tests/test_hyperlight_service_checker.py::test_spin_observer_rejects_missing_or_other_invocation_entry`](../tests/test_hyperlight_service_checker.py#L367)
- [`tests/test_hyperlight_service_checker.py::test_spin_observer_waits_for_the_current_live_marker`](../tests/test_hyperlight_service_checker.py#L387)
- [`tests/test_hyperlight_service_checker.py::test_template_probe_compares_frozen_generator_state_before_drawing`](../tests/test_hyperlight_service_checker.py#L401)
- [`tests/test_hyperlight_service_checker.py::test_warm_probe_rejects_replayed_runtime_randomness_and_preserves_samples`](../tests/test_hyperlight_service_checker.py#L425)
- [`tests/test_hyperlight_service_checker.py::test_driver_preserves_job33_failure_before_decoding_stdout`](../tests/test_hyperlight_service_checker.py#L477)
- [`tests/test_hyperlight_service_checker.py::test_driver_cannot_accept_json_from_a_failed_command`](../tests/test_hyperlight_service_checker.py#L511)
- [`tests/test_hyperlight_service_checker.py::test_driver_policy_preview_selects_machine_output`](../tests/test_hyperlight_service_checker.py#L551)
- [`tests/test_hyperlight_service_checker.py::test_driver_accepts_only_the_explicit_retained_grant_denial`](../tests/test_hyperlight_service_checker.py#L565)
- [`tests/test_hyperlight_service_checker.py::test_driver_matches_sibling_job_outcomes_and_cli_status`](../tests/test_hyperlight_service_checker.py#L585)
- [`tests/test_hyperlight_service_checker.py::test_expected_negative_still_rejects_command_and_observation_failures`](../tests/test_hyperlight_service_checker.py#L604)
- [`tests/test_hyperlight_service_checker.py::test_expected_negative_requires_a_retained_json_file`](../tests/test_hyperlight_service_checker.py#L612)
- [`tests/test_hyperlight_service_checker.py::test_host_capture_retains_the_current_policy_and_configuration_identities`](../tests/test_hyperlight_service_checker.py#L637)
- [`tests/test_hyperlight_service_checker.py::test_capture_observer_requires_the_selected_current_principal`](../tests/test_hyperlight_service_checker.py#L646)
- [`tests/test_hyperlight_service_checker.py::test_engine_observer_matches_selected_engine_and_artifact_pins`](../tests/test_hyperlight_service_checker.py#L659)
- [`tests/test_hyperlight_service_checker.py::test_host_capture_rejects_invalid_identity_or_time_binding`](../tests/test_hyperlight_service_checker.py#L680)
- [`tests/test_hyperlight_service_checker.py::test_named_evidence_binds_the_raw_adopted_definition_digest`](../tests/test_hyperlight_service_checker.py#L686)
- [`tests/test_hyperlight_service_checker.py::test_held_controls_keep_entry_triggers_late_release_and_fresh_runs`](../tests/test_hyperlight_service_checker.py#L718)
- [`tests/test_hyperlight_service_checker.py::test_held_controls_reject_an_unreached_or_finished_call`](../tests/test_hyperlight_service_checker.py#L782)
- [`tests/test_hyperlight_service_checker.py::test_remaining_window_skips_completed_phases_and_reports_its_actual_scope`](../tests/test_hyperlight_service_checker.py#L798)

<a id="witness-tests-test-job-authoring-py"></a>
### [`tests/test_job_authoring.py`](../tests/test_job_authoring.py)

Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`).

- [`tests/test_job_authoring.py::test_installed_helper_proposes_scoped_authority_without_applying`](../tests/test_job_authoring.py#L61)
- [`tests/test_job_authoring.py::test_installed_check_keeps_its_package_bytes_when_upgrade_selects_new_assets`](../tests/test_job_authoring.py#L107)
- [`tests/test_job_authoring.py::test_missing_installed_bundle_explains_acquisition_and_preserves_instance`](../tests/test_job_authoring.py#L149)
- [`tests/test_job_authoring.py::test_preparation_selects_developed_bundle_without_replacing_installed_bytes`](../tests/test_job_authoring.py#L163)
- [`tests/test_job_authoring.py::test_preparation_refuses_conflicts_instead_of_replacing_adopted_authority`](../tests/test_job_authoring.py#L200)
- [`tests/test_job_authoring.py::test_publication_fields_bind_the_actual_bytes`](../tests/test_job_authoring.py#L218)

<a id="witness-tests-test-hyperlight-proxy-client-py"></a>
### [`tests/test_hyperlight_proxy_client.py`](../tests/test_hyperlight_proxy_client.py)

Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`).

- [`tests/test_hyperlight_proxy_client.py::test_maintained_clients_use_fragmented_proxy_streams`](../tests/test_hyperlight_proxy_client.py#L205)
- [`tests/test_hyperlight_proxy_client.py::test_guest_client_preserves_the_services_selected_authentication`](../tests/test_hyperlight_proxy_client.py#L223)
- [`tests/test_hyperlight_proxy_client.py::test_tls_refusal_precedes_application_request`](../tests/test_hyperlight_proxy_client.py#L239)
- [`tests/test_hyperlight_proxy_client.py::test_http_proxy_denial_is_a_completed_negative_finding`](../tests/test_hyperlight_proxy_client.py#L265)
- [`tests/test_hyperlight_proxy_client.py::test_adopted_status_input_controls_finding_and_invalid_input_never_contacts_origin`](../tests/test_hyperlight_proxy_client.py#L279)

<a id="witness-tests-test-hyperlight-rootfs-py"></a>
### [`tests/test_hyperlight_rootfs.py`](../tests/test_hyperlight_rootfs.py)

Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`).

- [`tests/test_hyperlight_rootfs.py::test_rootfs_addition_preserves_existing_files_and_creates_library_parents`](../tests/test_hyperlight_rootfs.py#L49)
- [`tests/test_hyperlight_rootfs.py::test_incomplete_guest_image_fails_before_adding_ssl`](../tests/test_hyperlight_rootfs.py#L70)
- [`tests/test_hyperlight_rootfs.py::test_pinned_package_is_verified_before_only_required_regular_members_are_added`](../tests/test_hyperlight_rootfs.py#L84)

<a id="witness-proxy-src-jobs-proxy-stream-rs-jobs-proxy-stream-tests"></a>
### [`proxy/src/jobs/proxy_stream.rs`](../proxy/src/jobs/proxy_stream.rs)

Selection: [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::proxy_stream::tests::guest_cannot_select_host_transport_or_forge_authority -- --exact`](../proxy/src/jobs/proxy_stream.rs#L147)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::proxy_stream::tests::gateway_header_preserves_the_services_selected_authentication -- --exact`](../proxy/src/jobs/proxy_stream.rs#L168)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::proxy_stream::tests::public_egress_needs_only_gate_policy_and_revocation_closes_streams -- --exact`](../proxy/src/jobs/proxy_stream.rs#L206)

<a id="witness-tests-test-hyperlight-network-witness-py"></a>
### [`tests/test_hyperlight_network_witness.py`](../tests/test_hyperlight_network_witness.py)

Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`).

- [`tests/test_hyperlight_network_witness.py::test_witness_accepts_the_reached_core_findings`](../tests/test_hyperlight_network_witness.py#L48)
- [`tests/test_hyperlight_network_witness.py::test_platform_client_uses_only_selected_proxy_and_strict_guest_tls`](../tests/test_hyperlight_network_witness.py#L58)
- [`tests/test_hyperlight_network_witness.py::test_redirect_clients_actually_follow_one_location`](../tests/test_hyperlight_network_witness.py#L110)
- [`tests/test_hyperlight_network_witness.py::test_core_redirect_diagnostic_preserves_default_and_stops_after_one_hop`](../tests/test_hyperlight_network_witness.py#L180)
- [`tests/test_hyperlight_network_witness.py::test_redirect_origin_serves_the_target_without_another_redirect`](../tests/test_hyperlight_network_witness.py#L207)
- [`tests/test_hyperlight_network_witness.py::test_redirect_refusal_requires_the_second_exact_run_proxy_observation`](../tests/test_hyperlight_network_witness.py#L236)
- [`tests/test_hyperlight_network_witness.py::test_redirect_witness_pairs_permitted_follows_with_contact_free_target_refusal`](../tests/test_hyperlight_network_witness.py#L262)
- [`tests/test_hyperlight_network_witness.py::test_scope_witness_requires_negative_findings_zero_denied_contacts_and_selected_engine`](../tests/test_hyperlight_network_witness.py#L314)
- [`tests/test_hyperlight_network_witness.py::test_cache_witness_requires_expiry_and_separate_adopted_gate_evidence`](../tests/test_hyperlight_network_witness.py#L374)
- [`tests/test_hyperlight_network_witness.py::test_shared_modes_do_not_replay_completed_cases`](../tests/test_hyperlight_network_witness.py#L442)
- [`tests/test_hyperlight_network_witness.py::test_direct_denial_requires_a_complete_typed_result`](../tests/test_hyperlight_network_witness.py#L464)
- [`tests/test_hyperlight_network_witness.py::test_named_denial_requires_a_negative_finding`](../tests/test_hyperlight_network_witness.py#L485)
- [`tests/test_hyperlight_network_witness.py::test_tls_failure_requires_an_observed_guest_error`](../tests/test_hyperlight_network_witness.py#L511)
- [`tests/test_hyperlight_network_witness.py::test_tls_denial_cause_requires_exact_proxy_audit`](../tests/test_hyperlight_network_witness.py#L544)
- [`tests/test_hyperlight_network_witness.py::test_continuation_checks_selected_artifacts_before_runtime`](../tests/test_hyperlight_network_witness.py#L594)
- [`tests/test_hyperlight_network_witness.py::test_complete_driver_runs_only_selected_calls_and_retains_separate_contacts`](../tests/test_hyperlight_network_witness.py#L623)
- [`tests/test_hyperlight_network_witness.py::test_lifetime_continuation_skips_completed_authority_and_transport_cases`](../tests/test_hyperlight_network_witness.py#L782)
- [`tests/test_hyperlight_network_witness.py::test_held_response_observes_eof_before_late_release`](../tests/test_hyperlight_network_witness.py#L834)
- [`tests/test_hyperlight_network_witness.py::test_http_origin_retains_disconnect_and_late_response_observations`](../tests/test_hyperlight_network_witness.py#L855)
- [`tests/test_hyperlight_network_witness.py::test_teardown_probe_distinguishes_live_closed_and_missing_endpoint`](../tests/test_hyperlight_network_witness.py#L883)
- [`tests/test_hyperlight_network_witness.py::test_live_delegation_filters_stopped_and_foreign_generations_before_uniqueness`](../tests/test_hyperlight_network_witness.py#L895)
- [`tests/test_hyperlight_network_witness.py::test_platform_delegate_binds_input_generation_and_live_backend`](../tests/test_hyperlight_network_witness.py#L965)
- [`tests/test_hyperlight_network_witness.py::test_platform_named_lifetime_observes_http_eof_and_backend_teardown`](../tests/test_hyperlight_network_witness.py#L1003)
- [`tests/test_hyperlight_network_witness.py::test_named_lifetime_refuses_a_positive_or_unrelated_failure`](../tests/test_hyperlight_network_witness.py#L1063)
- [`tests/test_hyperlight_network_witness.py::test_cycle_credit_requires_exact_run_gate_and_dependency_reason`](../tests/test_hyperlight_network_witness.py#L1081)
- [`tests/test_hyperlight_network_witness.py::test_lifetime_driver_requires_fresh_runs_and_current_policy_cache`](../tests/test_hyperlight_network_witness.py#L1108)
- [`tests/test_hyperlight_network_witness.py::test_platform_named_lifetimes_require_same_subject_freshness_without_direct_replay`](../tests/test_hyperlight_network_witness.py#L1158)
- [`tests/test_hyperlight_network_witness.py::test_authority_driver_checks_refusal_offline_effects_and_restores_policy`](../tests/test_hyperlight_network_witness.py#L1231)

<a id="witness-tests-test-blackbox-execution-receipt-py"></a>
### [`tests/test_blackbox_execution_receipt.py`](../tests/test_blackbox_execution_receipt.py)

Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.selector_controls == 'true' && needs.ci-changes.outputs.addons != 'true'`); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name != 'schedule' && github.event_name != 'workflow_dispatch')`); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`).

- [`tests/test_blackbox_execution_receipt.py::test_authority_receipts_keep_observations_and_refuse_incomplete_execution`](../tests/test_blackbox_execution_receipt.py#L22)
- [`tests/test_blackbox_execution_receipt.py::test_authority_selection_and_successful_process_exit_are_not_executed_coverage`](../tests/test_blackbox_execution_receipt.py#L60)
- [`tests/test_blackbox_execution_receipt.py::test_native_selector_observes_real_libtest_and_refuses_incomplete_results`](../tests/test_blackbox_execution_receipt.py#L75)
- [`tests/test_blackbox_execution_receipt.py::test_native_phases_resolve_current_catalogue_and_keep_the_prepared_job_required`](../tests/test_blackbox_execution_receipt.py#L137)
- [`tests/test_blackbox_execution_receipt.py::test_two_engine_receipt_requires_both_engines_and_owned_cleanup`](../tests/test_blackbox_execution_receipt.py#L146)
- [`tests/test_blackbox_execution_receipt.py::test_focused_shell_caller_cannot_pass_from_collection_only`](../tests/test_blackbox_execution_receipt.py#L157)
- [`tests/test_blackbox_execution_receipt.py::test_real_pytest_retains_parameter_cases_and_rejects_partial_execution`](../tests/test_blackbox_execution_receipt.py#L170)
- [`tests/test_blackbox_execution_receipt.py::test_named_platform_exclusion_does_not_excuse_other_skips`](../tests/test_blackbox_execution_receipt.py#L206)
- [`tests/test_blackbox_execution_receipt.py::test_procedure_requires_every_named_checkpoint_from_this_run`](../tests/test_blackbox_execution_receipt.py#L225)
- [`tests/test_blackbox_execution_receipt.py::test_guest_user_and_root_are_not_interchangeable`](../tests/test_blackbox_execution_receipt.py#L250)
- [`tests/test_blackbox_execution_receipt.py::test_guest_phase_needs_its_independent_host_observer`](../tests/test_blackbox_execution_receipt.py#L257)
- [`tests/test_blackbox_execution_receipt.py::test_guest_destination_observations_are_retained_in_the_phase_receipt`](../tests/test_blackbox_execution_receipt.py#L279)
- [`tests/test_blackbox_execution_receipt.py::test_explicit_optional_selection_makes_its_skipped_case_required`](../tests/test_blackbox_execution_receipt.py#L291)

<a id="witness-tests-test-blackbox-catalogue-py"></a>
### [`tests/test_blackbox_catalogue.py`](../tests/test_blackbox_catalogue.py)

Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.selector_controls == 'true' && needs.ci-changes.outputs.addons != 'true'`); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name != 'schedule' && github.event_name != 'workflow_dispatch')`); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`).

- [`tests/test_blackbox_catalogue.py::test_inline_rust_modules_keep_distinct_executable_identities`](../tests/test_blackbox_catalogue.py#L21)
- [`tests/test_blackbox_catalogue.py::test_component_private_tests_resolve_from_the_declared_library_path`](../tests/test_blackbox_catalogue.py#L40)
- [`tests/test_blackbox_catalogue.py::test_workspace_library_keeps_private_tests_with_the_selected_package`](../tests/test_blackbox_catalogue.py#L57)
- [`tests/test_blackbox_catalogue.py::test_catalogue_rejects_structural_drift`](../tests/test_blackbox_catalogue.py#L128)
- [`tests/test_blackbox_catalogue.py::test_current_catalogue_resolves_all_controls_and_external_families`](../tests/test_blackbox_catalogue.py#L164)
- [`tests/test_blackbox_catalogue.py::test_cargo_commands_use_the_witness_manifest_and_proxy_default`](../tests/test_blackbox_catalogue.py#L171)
- [`tests/test_blackbox_catalogue.py::test_host_protocol_selection_includes_nested_configured_checks_once`](../tests/test_blackbox_catalogue.py#L183)
- [`tests/test_blackbox_catalogue.py::test_procedure_workflow_selection_preserves_repository_and_module_paths`](../tests/test_blackbox_catalogue.py#L198)
- [`tests/test_blackbox_catalogue.py::test_workflow_selection_agrees_with_real_pytest_exclusions`](../tests/test_blackbox_catalogue.py#L214)
- [`tests/test_blackbox_catalogue.py::test_unresolved_shared_phase_operand_cannot_pass_generation`](../tests/test_blackbox_catalogue.py#L241)
- [`tests/test_blackbox_catalogue.py::test_cargo_identity_requires_its_real_module_and_keeps_ignore_selection`](../tests/test_blackbox_catalogue.py#L253)
- [`tests/test_blackbox_catalogue.py::test_cargo_library_root_uses_its_real_module`](../tests/test_blackbox_catalogue.py#L284)
- [`tests/test_blackbox_catalogue.py::test_native_host_selection_retains_partial_observations`](../tests/test_blackbox_catalogue.py#L308)
- [`tests/test_blackbox_catalogue.py::test_native_host_missing_input_is_incomplete_without_dispatch`](../tests/test_blackbox_catalogue.py#L370)
- [`tests/test_blackbox_catalogue.py::test_native_case_requires_one_executed_test_instead_of_target_pass_text`](../tests/test_blackbox_catalogue.py#L387)

<a id="witness-tests-proxy-contracts-test-support-audit-recovery-py"></a>
### [`tests/proxy_contracts/test_support_audit_recovery.py`](../tests/proxy_contracts/test_support_audit_recovery.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_support_audit_recovery.py::test_recurring_support_recovery_keeps_locks_and_rechecks_changed_generations`](../tests/proxy_contracts/test_support_audit_recovery.py#L108)

<a id="witness-tests-proxy-contracts-test-shared-authority-assurance-py"></a>
### [`tests/proxy_contracts/test_shared_authority_assurance.py`](../tests/proxy_contracts/test_shared_authority_assurance.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_shared_authority_assurance.py::test_deterministic_controller_observes_native_decisions_and_origin_effects`](../tests/proxy_contracts/test_shared_authority_assurance.py#L28)

<a id="witness-proxy-tests-credential-http-codex-rs"></a>
### [`proxy/tests/credential_http/codex.rs`](../proxy/tests/credential_http/codex.rs)

Selection: [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.inspection_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.audit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.archive_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.boot_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.flow_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.trace_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.client_tests == 'true' && needs.native-changes.outputs.coord_tests != 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.operator_cli_component_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_unit_tests == 'true' && needs.native-changes.outputs.coord != 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http codex::imported_login_two_rotations_reload_restart_and_redaction -- --exact`](../proxy/tests/credential_http/codex.rs#L279)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http codex::credentials_do_not_inherit_other_origins_routes_clients_or_beneficiaries -- --exact`](../proxy/tests/credential_http/codex.rs#L393)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http codex::host_import_requires_a_subscription_pair_and_unique_beneficiary -- --exact`](../proxy/tests/credential_http/codex.rs#L553)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http codex::refresh_observation_uses_the_final_route_json_and_only_imported_authentication -- --exact`](../proxy/tests/credential_http/codex.rs#L595)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http codex::refresh_trailers_cannot_supply_unobserved_authentication -- --exact`](../proxy/tests/credential_http/codex.rs#L700)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http codex::concurrent_issuance_retains_each_token_under_one_import -- --exact`](../proxy/tests/credential_http/codex.rs#L764)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http codex::revocation_or_reimport_during_exchange_cannot_restore_old_authority -- --exact`](../proxy/tests/credential_http/codex.rs#L796)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http codex::run_scoped_import_follows_the_verified_backend_lifetime -- --exact`](../proxy/tests/credential_http/codex.rs#L830) — `#[cfg(target_os = "linux")]`
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http codex::persistent_import_survives_rename_without_widening_authority -- --exact`](../proxy/tests/credential_http/codex.rs#L908)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http codex::guest_markers_expiry_identity_and_stopped_run_do_not_create_authority -- --exact`](../proxy/tests/credential_http/codex.rs#L1008)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http codex::imported_credentials_do_not_bypass_upstream_tls_verification -- --exact`](../proxy/tests/credential_http/codex.rs#L1088)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http codex::malformed_duplicate_and_redirected_issuance_cannot_authorize_replacements -- --exact`](../proxy/tests/credential_http/codex.rs#L1110)

<a id="witness-proxy-tests-native-coord-reviews-rs"></a>
### [`proxy/tests/native_coord/reviews.rs`](../proxy/tests/native_coord/reviews.rs)

Selection: ignored by default; [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only); step matrix.os == 'ubuntu-latest'`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord reviews::code_and_report_checks_challenges_corrections_and_independent_dispositions -- --exact --ignored`](../proxy/tests/native_coord/reviews.rs#L100) — `#[ignore = "requires pinned NATS; real assigned checks, challenges and attributed dispositions"]`

<a id="witness-proxy-tests-native-coord-work-rs"></a>
### [`proxy/tests/native_coord/work.rs`](../proxy/tests/native_coord/work.rs)

Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord work::self_stop_api_refuses_scope_bypass_and_retains_original_request -- --exact --ignored`](../proxy/tests/native_coord/work.rs#L39) — `#[cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; controlled run authority, not an installed sandbox witness"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord work::commissioning_observation_and_followup_use_separate_selected_permissions -- --exact --ignored`](../proxy/tests/native_coord/work.rs#L196) — `#[ignore = "requires pinned NATS"]`
Selection: ignored by default; [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only); step matrix.os == 'ubuntu-latest'`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord work::native_work_claims_replay_identity_revocation_and_crash_recovery -- --exact --ignored`](../proxy/tests/native_coord/work.rs#L293) — `#[ignore = "requires pinned NATS; set SAFEYOLO_WORK_RETAIN_SECONDS=1800 for real duration proof"]`

<a id="witness-proxy-tests-native-coord-outputs-rs"></a>
### [`proxy/tests/native_coord/outputs.rs`](../proxy/tests/native_coord/outputs.rs)

Selection: ignored by default; [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only); step matrix.os == 'ubuntu-latest'`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord outputs::retained_external_outputs_recover_once_or_reject_stale_publication -- --exact --ignored`](../proxy/tests/native_coord/outputs.rs#L23) — `#[ignore = "requires pinned NATS; isolated real publication, cancellation and restart boundaries"]`

<a id="witness-proxy-tests-native-coord-attestations-rs"></a>
### [`proxy/tests/native_coord/attestations.rs`](../proxy/tests/native_coord/attestations.rs)

Selection: ignored by default; [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only); step matrix.os == 'ubuntu-latest'`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord attestations::native_attestations_exact_candidate_authorship_replay_and_recovery -- --exact --ignored`](../proxy/tests/native_coord/attestations.rs#L43) — `#[ignore = "requires pinned NATS; exact-target identity, authenticated evidence and interruption controls"]`

<a id="witness-proxy-tests-native-coord-federation-rs"></a>
### [`proxy/tests/native_coord/federation.rs`](../proxy/tests/native_coord/federation.rs)

Selection: ignored by default; [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only); step matrix.os == 'ubuntu-latest'`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::two_safeyolos_share_only_home_authority_across_partition_restart_and_revocation -- --exact --ignored`](../proxy/tests/native_coord/federation.rs#L267) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; two real owned native SafeYolo instances"]`
Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::loopback_preserves_authority_retained_notifications_and_recovery -- --exact --ignored`](../proxy/tests/native_coord/federation.rs#L273) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; two owned instances over explicit loopback"]`

<a id="witness-proxy-src-coord-rooms-federation-tailscale-rs-coord-rooms-federation-tailscale-tests"></a>
### [`proxy/src/coord_rooms/federation/tailscale.rs`](../proxy/src/coord_rooms/federation/tailscale.rs)

Selection: [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::federation::tailscale::tests::a_private_address_or_subnet_route_does_not_identify_a_node -- --exact`](../proxy/src/coord_rooms/federation/tailscale.rs#L162)

<a id="witness-proxy-src-external-ingress-tests-rs"></a>
### [`proxy/src/external_ingress/tests.rs`](../proxy/src/external_ingress/tests.rs)

Selection: [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib external_ingress::tests::curl_http_connect_reuses_policy_credentials_budgets_and_scoped_store -- --exact`](../proxy/src/external_ingress/tests.rs#L247)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib external_ingress::tests::occupied_bind_missing_replaced_target_remove_and_restart_preserve_owners -- --exact`](../proxy/src/external_ingress/tests.rs#L438)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib external_ingress::tests::zero_body_retention_stays_metadata_only_for_external_flows -- --exact`](../proxy/src/external_ingress/tests.rs#L548)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib external_ingress::tests::ingress_endpoint_shield_stops_partition_hops_without_blocking_remote_ports -- --exact`](../proxy/src/external_ingress/tests.rs#L574)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib external_ingress::tests::bindings_reject_ambiguous_owners_and_duplicate_names_before_publication -- --exact`](../proxy/src/external_ingress/tests.rs#L642)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib external_ingress::tests::existing_uds_acceptor_is_required_and_replacement_cannot_claim_the_binding -- --exact`](../proxy/src/external_ingress/tests.rs#L669)

<a id="witness-proxy-src-http-policy-checks-execution-tests-rs"></a>
### [`proxy/src/http/policy_checks/execution_tests.rs`](../proxy/src/http/policy_checks/execution_tests.rs)

Selection: manual native phase `named-checks` (named execution receipt; ignored cases remain incomplete); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::policy_checks::execution_tests::named_invocation_enforces_adoption_input_and_pending_authority -- --exact`](../proxy/src/http/policy_checks/execution_tests.rs#L127)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::policy_checks::execution_tests::native_live_service_preserves_typed_results_cache_freshness_and_offline_preview -- --exact`](../proxy/src/http/policy_checks/execution_tests.rs#L253)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::policy_checks::execution_tests::native_live_service_distinguishes_negative_malformed_refused_and_oversized_results -- --exact`](../proxy/src/http/policy_checks/execution_tests.rs#L334)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::policy_checks::execution_tests::native_live_service_missing_grants_and_cycles_fail_without_contact -- --exact`](../proxy/src/http/policy_checks/execution_tests.rs#L411)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::policy_checks::execution_tests::native_live_service_limits_pending_cancels_transport_and_discards_late_evidence -- --exact`](../proxy/src/http/policy_checks/execution_tests.rs#L462)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::policy_checks::execution_tests::native_policy_change_during_service_wait_cannot_restore_old_admission -- --exact`](../proxy/src/http/policy_checks/execution_tests.rs#L545)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::policy_checks::execution_tests::native_job_fixture_preserves_selected_optional_linux_settings -- --exact`](../proxy/src/http/policy_checks/execution_tests.rs#L774)
Selection: manual native phase `named-checks` (named execution receipt; ignored cases remain incomplete); ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::policy_checks::execution_tests::native_installed_job_check_binds_observed_execution_and_reuses_only_valid_evidence -- --exact --ignored`](../proxy/src/http/policy_checks/execution_tests.rs#L852) — `#[ignore = "requires SAFEYOLO_POLICY_CHECK_PREPARED pointing to a prepared native instance"]`
Selection: manual native phase `named-checks` (named execution receipt; ignored cases remain incomplete); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::policy_checks::execution_tests::native_shutdown_joins_cancelled_check_transport_and_removes_its_listener -- --exact`](../proxy/src/http/policy_checks/execution_tests.rs#L1038)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::policy_checks::execution_tests::native_service_check_keeps_scoped_credentials_and_saved_authority -- --exact`](../proxy/src/http/policy_checks/execution_tests.rs#L1086)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::policy_checks::execution_tests::native_check_input_and_network_dependency_denials_make_no_target_contact -- --exact`](../proxy/src/http/policy_checks/execution_tests.rs#L1166)

<a id="witness-proxy-src-jobs-hyperlight-tests-rs"></a>
### [`proxy/src/jobs/hyperlight/tests.rs`](../proxy/src/jobs/hyperlight/tests.rs)

Selection: [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::copied_helpers_start_during_concurrent_staging -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L71)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::live_console_precedes_completion_and_survives_cancellation -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L103)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::console_command_refuses_a_previous_invocations_file_before_spawn -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L164)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::pinned_helper_captures_complete_streams_and_removes_runtime -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L186)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::github_admission_requires_capture_but_manual_typed_jobs_do_not -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L207)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::operator_selected_artifact_links_still_verify_the_copied_bytes -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L313)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::substituted_artifacts_and_manifest_architecture_fail_before_spawn -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L334)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::missing_artifacts_identify_role_path_and_os_error_before_discovery -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L386)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::missing_or_failed_vm_report_cannot_make_a_successful_helper_exit_pass -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L450)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::reaped_helpers_never_signal_a_stale_process_group -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L463)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::refused_group_signal_uses_owned_child_termination_and_reaps -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L496)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::refused_signals_wait_for_a_delayed_owned_child_exit -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L515)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::refused_termination_of_a_live_child_remains_a_cleanup_error -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L555)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::unproved_child_disposal_preserves_the_callers_runtime -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L578)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::deadline_kills_and_reaps_a_spinning_helper_before_returning -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L611)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::cancellation_stops_a_blocked_helper_and_preserves_no_runtime -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L641)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::stop_reaps_a_helper_that_exited_before_group_signalling -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L691)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::exited_helper_recovery_does_not_accept_a_live_helper -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L709)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::denied_group_kill_waits_for_delayed_helper_exit -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L733)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::stop_kills_descendants_before_reaping_an_exited_leader -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L763)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::exited_helper_recovery_never_signals_a_remaining_group -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L792)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::unsupported_authority_is_refused_and_relative_artifacts_follow_adopted_spec -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L815)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::template_identity_tracks_frozen_inputs_and_keeps_invocation_authority_separate -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L840)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::template_identity_binds_each_verified_runtime_manifest_input -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L904)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::hyperlight::tests::shutdown_removes_idle_templates_and_preserves_a_live_mapping_lease -- --exact`](../proxy/src/jobs/hyperlight/tests.rs#L962)

<a id="witness-tests-proxy-contracts-test-agent-api-config-py"></a>
### [`tests/proxy_contracts/test_agent_api_config.py`](../tests/proxy_contracts/test_agent_api_config.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_agent_api_config.py::test_agent_api_config_fields_and_hash_are_shared`](../tests/proxy_contracts/test_agent_api_config.py#L64)
- [`tests/proxy_contracts/test_agent_api_config.py::test_agent_api_config_reuses_local_auth_and_method_checks`](../tests/proxy_contracts/test_agent_api_config.py#L78)
- [`tests/proxy_contracts/test_agent_api_config.py::test_agent_api_config_reload_changes_fields_and_hash_then_retains_last_valid`](../tests/proxy_contracts/test_agent_api_config.py#L83)
- [`tests/proxy_contracts/test_agent_api_config.py::test_agent_api_config_hash_includes_unprojected_iam_permissions`](../tests/proxy_contracts/test_agent_api_config.py#L98)
- [`tests/proxy_contracts/test_agent_api_config.py::test_agent_api_config_only_serializes_projected_temporal_values`](../tests/proxy_contracts/test_agent_api_config.py#L123)

<a id="witness-tests-proxy-contracts-test-agent-api-status-py"></a>
### [`tests/proxy_contracts/test_agent_api_status.py`](../tests/proxy_contracts/test_agent_api_status.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_agent_api_status.py::test_agent_api_status_counts_real_requests_and_preserves_state_on_reload`](../tests/proxy_contracts/test_agent_api_status.py#L33)

<a id="witness-tests-proxy-contracts-test-operator-modes-and-listeners-py"></a>
### [`tests/proxy_contracts/test_operator_modes_and_listeners.py`](../tests/proxy_contracts/test_operator_modes_and_listeners.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_operator_modes_and_listeners.py::test_retained_admin_client_mode_change_reaches_live_enforcement`](../tests/proxy_contracts/test_operator_modes_and_listeners.py#L36)
- [`tests/proxy_contracts/test_operator_modes_and_listeners.py::test_retained_ignore_host_consumer_publishes_and_clears_native_entries`](../tests/proxy_contracts/test_operator_modes_and_listeners.py#L91)

<a id="witness-tests-proxy-contracts-test-operator-task-api-py"></a>
### [`tests/proxy_contracts/test_operator_task_api.py`](../tests/proxy_contracts/test_operator_task_api.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_operator_task_api.py::test_operator_client_registers_activates_and_clears_task_policy`](../tests/proxy_contracts/test_operator_task_api.py#L25)

<a id="witness-tests-proxy-contracts-test-github-git-py"></a>
### [`tests/proxy_contracts/test_github_git.py`](../tests/proxy_contracts/test_github_git.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_github_git.py::test_basic_git_password_is_substituted_by_the_native_gateway`](../tests/proxy_contracts/test_github_git.py#L49)
- [`tests/proxy_contracts/test_github_git.py::test_real_git_fetch_push_approval_retry_and_provider_failure`](../tests/proxy_contracts/test_github_git.py#L196)

<a id="witness-tests-proxy-contracts-test-native-dispatch-py"></a>
### [`tests/proxy_contracts/test_native_dispatch.py`](../tests/proxy_contracts/test_native_dispatch.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_dispatch.py::test_native_request_authority_duplicate_and_durable_restart`](../tests/proxy_contracts/test_native_dispatch.py#L47)
- [`tests/proxy_contracts/test_native_dispatch.py::test_withheld_ack_reconciles_same_envelope_without_second_publication`](../tests/proxy_contracts/test_native_dispatch.py#L87)
- [`tests/proxy_contracts/test_native_dispatch.py::test_absent_unknown_publication_is_never_automatically_replayed`](../tests/proxy_contracts/test_native_dispatch.py#L125)
- [`tests/proxy_contracts/test_native_dispatch.py::test_invalid_request_and_corrupt_ledger_do_not_publish`](../tests/proxy_contracts/test_native_dispatch.py#L139)
- [`tests/proxy_contracts/test_native_dispatch.py::test_installed_generation_and_site_consumers`](../tests/proxy_contracts/test_native_dispatch.py#L154)
- [`tests/proxy_contracts/test_native_dispatch.py::test_installed_inert_generation_and_site_consumers`](../tests/proxy_contracts/test_native_dispatch.py#L175)
- [`tests/proxy_contracts/test_native_dispatch.py::test_prepared_recovery_checks_order_and_never_resends`](../tests/proxy_contracts/test_native_dispatch.py#L237)
- [`tests/proxy_contracts/test_native_dispatch.py::test_pending_recovery_requires_current_authority_and_broker`](../tests/proxy_contracts/test_native_dispatch.py#L272)

<a id="witness-tests-proxy-contracts-test-native-mattermost-py"></a>
### [`tests/proxy_contracts/test_native_mattermost.py`](../tests/proxy_contracts/test_native_mattermost.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_mattermost.py::test_native_foreground_recovers_verification_and_poll_failures`](../tests/proxy_contracts/test_native_mattermost.py#L405)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_outage_diagnostics_are_strict_and_stale_authority_cannot_accept`](../tests/proxy_contracts/test_native_mattermost.py#L462)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_signal_interrupts_backoff_and_releases_listener_and_lease`](../tests/proxy_contracts/test_native_mattermost.py#L490)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_invalid_identity_or_transport_configuration_is_terminal`](../tests/proxy_contracts/test_native_mattermost.py#L512)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_authorization_outage_between_backlog_appends_retains_unsent_replies`](../tests/proxy_contracts/test_native_mattermost.py#L533)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_mapping_failure_or_reconciliation_keeps_safe_mapping_and_callback`](../tests/proxy_contracts/test_native_mattermost.py#L566)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_paging_deletion_retains_cursor_and_recovers_after_restart`](../tests/proxy_contracts/test_native_mattermost.py#L608)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_long_outage_pages_equal_timestamps_partial_failure_and_restart`](../tests/proxy_contracts/test_native_mattermost.py#L653)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_flat_conversation_without_projection_and_same_channel_reply`](../tests/proxy_contracts/test_native_mattermost.py#L691)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_flat_invalid_shapes_identity_and_timestamps_are_refused`](../tests/proxy_contracts/test_native_mattermost.py#L726)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_exchange_authority_restart_and_backend_isolation`](../tests/proxy_contracts/test_native_mattermost.py#L755)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_listener_bind_failure_keeps_projection_and_replies_available`](../tests/proxy_contracts/test_native_mattermost.py#L804)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_uncertain_callback_stays_pending_while_routine_exchange_continues`](../tests/proxy_contracts/test_native_mattermost.py#L820)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_callback_operator_verification_timeout_does_not_publish`](../tests/proxy_contracts/test_native_mattermost.py#L853)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_semantic_callback_authority_replay_and_restart`](../tests/proxy_contracts/test_native_mattermost.py#L879)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_uncertain_projection_reconciles_or_refuses_retry`](../tests/proxy_contracts/test_native_mattermost.py#L940)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_interrupted_projection_page_reconciles_without_reposting`](../tests/proxy_contracts/test_native_mattermost.py#L955)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_committed_wal_survives_killed_adapter_without_reposting`](../tests/proxy_contracts/test_native_mattermost.py#L978)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_uncertain_coord_reply_never_replays_after_restart`](../tests/proxy_contracts/test_native_mattermost.py#L1002)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_room_notifies_only_for_live_requests_from_configured_agent`](../tests/proxy_contracts/test_native_mattermost.py#L1038)
- [`tests/proxy_contracts/test_native_mattermost.py::test_native_callback_wire_limits_and_untrusted_schema`](../tests/proxy_contracts/test_native_mattermost.py#L1119)
- [`tests/proxy_contracts/test_native_mattermost.py::test_expiry_warning_extends_the_reviewed_declaration_once`](../tests/proxy_contracts/test_native_mattermost.py#L1150)

<a id="witness-tests-proxy-contracts-test-operational-events-py"></a>
### [`tests/proxy_contracts/test_operational_events.py`](../tests/proxy_contracts/test_operational_events.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_operational_events.py::test_selected_attention_loss_restart_and_current_observation`](../tests/proxy_contracts/test_operational_events.py#L122)
- [`tests/proxy_contracts/test_operational_events.py::test_audit_directory_sync_failure_stays_pending_then_retries_same_event`](../tests/proxy_contracts/test_operational_events.py#L207)
- [`tests/proxy_contracts/test_operational_events.py::test_signal_disclosure_uses_canonical_state_without_room_history`](../tests/proxy_contracts/test_operational_events.py#L255)
- [`tests/proxy_contracts/test_operational_events.py::test_guest_metadata_cannot_spoof_host_or_a_different_generation`](../tests/proxy_contracts/test_operational_events.py#L301)
- [`tests/proxy_contracts/test_operational_events.py::test_guest_source_survives_abrupt_child_and_owner_exit`](../tests/proxy_contracts/test_operational_events.py#L349)

<a id="witness-tests-proxy-contracts-test-outbound-effects-py"></a>
### [`tests/proxy_contracts/test_outbound_effects.py`](../tests/proxy_contracts/test_outbound_effects.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_outbound_effects.py::test_completed_connect_trace_accepts_padded_pid`](../tests/proxy_contracts/test_outbound_effects.py#L83)
- [`tests/proxy_contracts/test_outbound_effects.py::test_reserved_and_denied_requests_make_no_ip_connect`](../tests/proxy_contracts/test_outbound_effects.py#L91)
- [`tests/proxy_contracts/test_outbound_effects.py::test_reserved_and_denied_requests_make_no_dns_query`](../tests/proxy_contracts/test_outbound_effects.py#L174)

<a id="witness-tests-proxy-contracts-test-single-event-log-py"></a>
### [`tests/proxy_contracts/test_single_event_log.py`](../tests/proxy_contracts/test_single_event_log.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_single_event_log.py::test_selected_route_reaches_operator_logs_and_scoped_explain`](../tests/proxy_contracts/test_single_event_log.py#L40)
- [`tests/proxy_contracts/test_single_event_log.py::test_failed_direct_attempt_is_not_delivery_and_missing_evidence_has_no_route`](../tests/proxy_contracts/test_single_event_log.py#L90)
- [`tests/proxy_contracts/test_single_event_log.py::test_retired_setting_does_not_touch_historical_files_during_reload`](../tests/proxy_contracts/test_single_event_log.py#L107)

<a id="witness-tests-proxy-contracts-test-request-diagnosis-py"></a>
### [`tests/proxy_contracts/test_request_diagnosis.py`](../tests/proxy_contracts/test_request_diagnosis.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_request_diagnosis.py::test_offline_pre_response_failure_stage`](../tests/proxy_contracts/test_request_diagnosis.py#L62)
- [`tests/proxy_contracts/test_request_diagnosis.py::test_client_tls_failure_has_no_invented_inner_request`](../tests/proxy_contracts/test_request_diagnosis.py#L92)
- [`tests/proxy_contracts/test_request_diagnosis.py::test_native_transport_diagnoses_agree_across_readers`](../tests/proxy_contracts/test_request_diagnosis.py#L113)
- [`tests/proxy_contracts/test_request_diagnosis.py::test_offline_credential_decision_is_local`](../tests/proxy_contracts/test_request_diagnosis.py#L155)
- [`tests/proxy_contracts/test_request_diagnosis.py::test_route_challenge_and_required_approval_are_different`](../tests/proxy_contracts/test_request_diagnosis.py#L201)
- [`tests/proxy_contracts/test_request_diagnosis.py::test_opaque_or_unparsed_tunnel_and_missing_request_have_limits`](../tests/proxy_contracts/test_request_diagnosis.py#L224)
- [`tests/proxy_contracts/test_request_diagnosis.py::test_connect_join_rejects_other_owners_siblings_and_restart`](../tests/proxy_contracts/test_request_diagnosis.py#L251)

<a id="witness-tests-proxy-contracts-test-traffic-follow-py"></a>
### [`tests/proxy_contracts/test_traffic_follow.py`](../tests/proxy_contracts/test_traffic_follow.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_traffic_follow.py::test_follow_selects_fields_and_agents_before_sse_completes`](../tests/proxy_contracts/test_traffic_follow.py#L68)
- [`tests/proxy_contracts/test_traffic_follow.py::test_follow_observes_intercepted_https_without_test_context`](../tests/proxy_contracts/test_traffic_follow.py#L156)
- [`tests/proxy_contracts/test_traffic_follow.py::test_follow_terminal_escapes_payload_and_cancels_with_ctrl_c`](../tests/proxy_contracts/test_traffic_follow.py#L176)
- [`tests/proxy_contracts/test_traffic_follow.py::test_follow_reports_disconnect_and_exits_when_idle_pipe_closes`](../tests/proxy_contracts/test_traffic_follow.py#L221)
- [`tests/proxy_contracts/test_traffic_follow.py::test_follow_handles_a_full_output_pipe`](../tests/proxy_contracts/test_traffic_follow.py#L237)

<a id="witness-tests-proxy-contracts-test-public-arm-install-workflow-py"></a>
### [`tests/proxy_contracts/test_public_arm_install_workflow.py`](../tests/proxy_contracts/test_public_arm_install_workflow.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_public_arm_install_workflow.py::test_public_mode_selects_one_arm_job_and_keeps_old_mode`](../tests/proxy_contracts/test_public_arm_install_workflow.py#L40)
- [`tests/proxy_contracts/test_public_arm_install_workflow.py::test_staged_onboarding_restores_checkout_imports`](../tests/proxy_contracts/test_public_arm_install_workflow.py#L171)
- [`tests/proxy_contracts/test_public_arm_install_workflow.py::test_current_observer_requires_an_uncached_store_and_preserves_existing_inputs`](../tests/proxy_contracts/test_public_arm_install_workflow.py#L210)
- [`tests/proxy_contracts/test_public_arm_install_workflow.py::test_current_download_and_installer_refusal_keep_source_binding_and_reached_exits`](../tests/proxy_contracts/test_public_arm_install_workflow.py#L237)
- [`tests/proxy_contracts/test_public_arm_install_workflow.py::test_workflow_callers_remove_tokens_and_preserve_observer_exit_and_private_logs`](../tests/proxy_contracts/test_public_arm_install_workflow.py#L267)
- [`tests/proxy_contracts/test_public_arm_install_workflow.py::test_report_step_preserves_missing_result_as_unobserved`](../tests/proxy_contracts/test_public_arm_install_workflow.py#L316)
- [`tests/proxy_contracts/test_public_arm_install_workflow.py::test_complete_metadata_comparison_detects_material_changes`](../tests/proxy_contracts/test_public_arm_install_workflow.py#L368)
- [`tests/proxy_contracts/test_public_arm_install_workflow.py::test_observer_refuses_installed_tree_that_does_not_reach_acquired_assets`](../tests/proxy_contracts/test_public_arm_install_workflow.py#L391)
- [`tests/proxy_contracts/test_public_arm_install_workflow.py::test_observer_command_preserves_actual_binding_and_fails_on_wrong_metadata`](../tests/proxy_contracts/test_public_arm_install_workflow.py#L403)

<a id="witness-proxy-tests-native-coord-catch-up-rs"></a>
### [`proxy/tests/native_coord/catch_up.rs`](../proxy/tests/native_coord/catch_up.rs)

Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord catch_up::native_catch_up_keeps_current_authority_and_inspectable_bounded_history -- --exact --ignored`](../proxy/tests/native_coord/catch_up.rs#L3) — `#[ignore = "requires pinned NATS; exercises derived catch-up CLI with real stores"]`

<a id="witness-proxy-tests-native-coord-continuation-rs"></a>
### [`proxy/tests/native_coord/continuation.rs`](../proxy/tests/native_coord/continuation.rs)

Selection: ignored by default; [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only); step matrix.os == 'ubuntu-latest'`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord continuation::continuation_recovers_once_and_retains_delivery_across_restart -- --exact --ignored`](../proxy/tests/native_coord/continuation.rs#L14) — `#[ignore = "requires pinned NATS; real commit interruption, discarded response and restart delivery"]`

<a id="witness-proxy-tests-native-coord-diagnostics-rs"></a>
### [`proxy/tests/native_coord/diagnostics.rs`](../proxy/tests/native_coord/diagnostics.rs)

Selection: [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.inspection_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.audit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.archive_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.boot_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.flow_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.trace_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.client_tests == 'true' && needs.native-changes.outputs.coord_tests != 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.operator_cli_component_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_unit_tests == 'true' && needs.native-changes.outputs.coord != 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord diagnostics::failed_attention_resolution_preserves_each_source_position_and_its_failure -- --exact`](../proxy/tests/native_coord/diagnostics.rs#L123)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord diagnostics::tool_failure_preserves_original_and_bounded_reader_states -- --exact`](../proxy/tests/native_coord/diagnostics.rs#L174)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord diagnostics::diagnostic_limits_and_failures_never_replace_or_repeat_the_original -- --exact`](../proxy/tests/native_coord/diagnostics.rs#L218)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord diagnostics::error_body_states_and_correlation_remain_explicit -- --exact`](../proxy/tests/native_coord/diagnostics.rs#L271)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord diagnostics::reduced_failure_details_preserve_body_retry_information -- --exact`](../proxy/tests/native_coord/diagnostics.rs#L327)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord diagnostics::diagnostic_limits_describe_truncation_after_redaction_and_sanitization -- --exact`](../proxy/tests/native_coord/diagnostics.rs#L353)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord diagnostics::sensitive_and_unbounded_failures_do_not_escape_to_mcp -- --exact`](../proxy/tests/native_coord/diagnostics.rs#L408)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord diagnostics::real_agent_api_refusal_uses_its_existing_scoped_audit_reader -- --exact`](../proxy/tests/native_coord/diagnostics.rs#L454)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord diagnostics::generic_transport_and_explicit_diagnostic_reads_do_not_collect -- --exact`](../proxy/tests/native_coord/diagnostics.rs#L508)

<a id="witness-proxy-tests-native-coord-factory-rs"></a>
### [`proxy/tests/native_coord/factory.rs`](../proxy/tests/native_coord/factory.rs)

Selection: ignored by default; [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only); step matrix.os == 'ubuntu-latest'`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord factory::factory_selection_enforces_native_obligations_for_direct_callers -- --exact --ignored`](../proxy/tests/native_coord/factory.rs#L69) — `#[ignore = "requires pinned NATS; real approved Factory and authenticated public API"]`
Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord factory::interactive_coding_client_and_factory_supervisor_share_native_work -- --exact --ignored`](../proxy/tests/native_coord/factory.rs#L144) — `#[ignore = "requires pinned NATS and separate private SAFEYOLO_COORD_INTERACTIVE_HOME / SAFEYOLO_COORD_MODEL_HOME native Codex homes"]`

<a id="witness-proxy-tests-native-coord-federation-guided-rs"></a>
### [`proxy/tests/native_coord/federation/guided.rs`](../proxy/tests/native_coord/federation/guided.rs)

Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::guided::guided_connection_material_and_addressed_handoffs_use_existing_checks -- --exact --ignored`](../proxy/tests/native_coord/federation/guided.rs#L57) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; real guided CLI across independently initialized roots"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::guided::guided_support_and_approval_selection_keep_distinct_authority -- --exact --ignored`](../proxy/tests/native_coord/federation/guided.rs#L204) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; real guided policy previews and application"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::guided::guided_stale_preview_is_refused_and_factory_binding_is_not_inherited -- --exact --ignored`](../proxy/tests/native_coord/federation/guided.rs#L282) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; concurrent real guided edit and exact factory binding"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::guided::guided_verification_recovers_original_receipts_without_repeating_operations -- --exact --ignored`](../proxy/tests/native_coord/federation/guided.rs#L415) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; real human verification and original-receipt recovery"]`

<a id="witness-proxy-tests-native-coord-federation-modes-rs"></a>
### [`proxy/tests/native_coord/federation/modes.rs`](../proxy/tests/native_coord/federation/modes.rs)

Selection: ignored by default; [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only); step matrix.os == 'ubuntu-latest'`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::modes::renewal_and_explicit_rotation_preserve_retained_state_and_report_activation -- --exact --ignored`](../proxy/tests/native_coord/federation/modes.rs#L44) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; actual native certificate lifecycle"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::modes::same_path_peer_rotation_reports_restart_until_broker_loads_new_credentials -- --exact --ignored`](../proxy/tests/native_coord/federation/modes.rs#L296) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; actual same-path credential rotation and activation"]`

<a id="witness-proxy-tests-native-coord-federation-operator-rs"></a>
### [`proxy/tests/native_coord/federation/operator.rs`](../proxy/tests/native_coord/federation/operator.rs)

Selection: ignored by default; [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only); step matrix.os == 'ubuntu-latest'`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::operator::remote_saved_deciding_authority_preserves_the_canonical_pending_record -- --exact --ignored`](../proxy/tests/native_coord/federation/operator.rs#L44) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; two independently initialized native owners"]`
Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::operator::qualified_operator_direction_and_approval_keep_b_ownership_and_independent_checks -- --exact --ignored`](../proxy/tests/native_coord/federation/operator.rs#L183) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; two independently initialized native owners"]`

<a id="witness-proxy-tests-native-coord-federation-reliability-rs"></a>
### [`proxy/tests/native_coord/federation/reliability.rs`](../proxy/tests/native_coord/federation/reliability.rs)

Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::reliability::failed_peer_publication_does_not_hold_local_or_other_peer_hints -- --exact --ignored`](../proxy/tests/native_coord/federation/reliability.rs#L317) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; three independent instance roots and brokers"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::reliability::repeated_calls_reuse_connections_and_waits_release_consumers -- --exact --ignored`](../proxy/tests/native_coord/federation/reliability.rs#L413) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; three independent instance roots and brokers"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::reliability::accepted_publisher_exits_before_projection -- --exact --ignored`](../proxy/tests/native_coord/federation/reliability.rs#L587) — `#![cfg(target_os = "linux")]`; `#[ignore = "child helper for actual publisher exit immediately after JetStream acknowledgement"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::reliability::owner_repairs_after_publisher_exit_without_remote_polling -- --exact --ignored`](../proxy/tests/native_coord/federation/reliability.rs#L617) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; three independent instance roots and brokers"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::reliability::selected_sources_keep_independent_health_and_stop_disclosing_after_revoke -- --exact --ignored`](../proxy/tests/native_coord/federation/reliability.rs#L687) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; selected observer health and current disclosure grants"]`

<a id="witness-proxy-tests-native-coord-federation-support-rs"></a>
### [`proxy/tests/native_coord/federation/support.rs`](../proxy/tests/native_coord/federation/support.rs)

Selection: ignored by default; [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only); step matrix.os == 'ubuntu-latest'`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::support::authenticated_mutation_misrouted_to_another_trusted_instance_has_no_effect -- --exact --ignored`](../proxy/tests/native_coord/federation/support.rs#L197) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; deliberately route a mutation to another trusted owner"]`
Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::support::core_support_survives_notification_outage_and_local_owner_can_restore_core -- --exact --ignored`](../proxy/tests/native_coord/federation/support.rs#L263) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; independently fail JetStream and Core"]`
Selection: ignored by default; [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only); step matrix.os == 'ubuntu-latest'`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::support::remote_support_uses_owner_grants_receipts_and_independent_attention_sources -- --exact --ignored`](../proxy/tests/native_coord/federation/support.rs#L433) — `#![cfg(target_os = "linux")]`; `#[ignore = "requires pinned NATS; independent roots and controlled ingress runs"]`

<a id="witness-proxy-tests-native-coord-federation-support-audit-rs"></a>
### [`proxy/tests/native_coord/federation/support_audit.rs`](../proxy/tests/native_coord/federation/support_audit.rs)

Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::support::audit::direct_nats_refusals_record_destination_trust_principal_operation_and_phase -- --exact --ignored`](../proxy/tests/native_coord/federation/support_audit.rs#L42) — `#[ignore = "requires pinned NATS; direct authenticated destination refusal audit"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::support::audit::remote_final_audit_recovers_after_queue_failure_and_owner_termination -- --exact --ignored`](../proxy/tests/native_coord/federation/support_audit.rs#L227) — `#[ignore = "requires pinned NATS; queue exhaustion and real owner termination"]`

<a id="witness-proxy-tests-native-coord-federation-support-authority-rs"></a>
### [`proxy/tests/native_coord/federation/support_authority.rs`](../proxy/tests/native_coord/federation/support_authority.rs)

Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord federation::support::authority::four_owner_report_discovers_typed_upstream_downstream_and_destination_owned_authority -- --exact --ignored`](../proxy/tests/native_coord/federation/support_authority.rs#L202) — `#[ignore = "requires pinned NATS; four independently initialized roots, identities, TLS roots and brokers"]`

<a id="witness-proxy-tests-native-coord-github-rs"></a>
### [`proxy/tests/native_coord/github.rs`](../proxy/tests/native_coord/github.rs)

Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord github::native_github_read_uses_caller_service_and_preserves_local_work -- --exact --ignored`](../proxy/tests/native_coord/github.rs#L90) — `#[ignore = "requires pinned NATS; controlled external TLS fixture with real service controls"]`

<a id="witness-proxy-tests-native-coord-inventory-rs"></a>
### [`proxy/tests/native_coord/inventory.rs`](../proxy/tests/native_coord/inventory.rs)

Selection: ignored by default; [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord inventory::native_inventory_uses_current_grants_and_fixture_provider_evidence_across_restart -- --exact --ignored`](../proxy/tests/native_coord/inventory.rs#L67) — `#[ignore = "requires pinned NATS; owns disposable native services"]`

<a id="witness-proxy-tests-native-coord-room-status-rs"></a>
### [`proxy/tests/native_coord/room_status.rs`](../proxy/tests/native_coord/room_status.rs)

Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord room_status::native_room_status_current_authority_restart_and_cli -- --exact --ignored`](../proxy/tests/native_coord/room_status.rs#L37) — `#[ignore = "requires pinned NATS; exercises canonical combined room status"]`

<a id="witness-proxy-tests-native-coord-signals-rs"></a>
### [`proxy/tests/native_coord/signals.rs`](../proxy/tests/native_coord/signals.rs)

Selection: ignored by default; [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord signals::native_watch_clears_signal_attached_between_host_checks_during_audit_outage -- --exact --ignored`](../proxy/tests/native_coord/signals.rs#L229) — `#[ignore = "requires pinned NATS for setup; attachment runs with audit and broker unavailable"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord signals::native_watch_clears_approval_attached_between_host_checks_during_audit_outage -- --exact --ignored`](../proxy/tests/native_coord/signals.rs#L235) — `#[ignore = "requires pinned NATS for setup; attachment runs with audit and broker unavailable"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord signals::native_watch_recovers_final_signal_and_approval_changes_without_a_later_event -- --exact --ignored`](../proxy/tests/native_coord/signals.rs#L419) — `#[ignore = "requires pinned NATS for canonical room setup; operator recovery runs with it stopped"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord signals::native_watch_pty_recovers_complete_pending_state_while_a_choice_is_unfinished -- --exact --ignored`](../proxy/tests/native_coord/signals.rs#L805) — `#[ignore = "requires pinned NATS for setup; live PTY recovery runs with it stopped"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord signals::native_signals_author_page_watch_replay_and_restart -- --exact --ignored`](../proxy/tests/native_coord/signals.rs#L1005) — `#[ignore = "requires pinned NATS; exercises real authenticated signals and native watch"]`

<a id="witness-proxy-tests-native-coord-stage0-rs"></a>
### [`proxy/tests/native_coord/stage0.rs`](../proxy/tests/native_coord/stage0.rs)

Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord stage0::native_stage0_replay_and_delivery_survive_current_master_and_process_crashes -- --exact --ignored`](../proxy/tests/native_coord/stage0.rs#L87) — `#[ignore = "requires the pinned NATS binary and retained current-master CLI"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord stage0::native_brief_replay_preserves_delivered_revision_metadata_and_authorized_reads -- --exact --ignored`](../proxy/tests/native_coord/stage0.rs#L540) — `#[ignore = "requires the pinned NATS binary; owns isolated native services"]`

<a id="witness-proxy-tests-native-coord-supervision-rs"></a>
### [`proxy/tests/native_coord/supervision.rs`](../proxy/tests/native_coord/supervision.rs)

Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord supervision::native_action_receipt_recovers_after_lost_response_and_proxy_restart -- --exact --ignored`](../proxy/tests/native_coord/supervision.rs#L126) — `#[ignore = "requires pinned NATS; deliberately discards an authenticated delivery response"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord supervision::native_delivery_is_not_completed_by_narration_and_restart_uses_current_work -- --exact --ignored`](../proxy/tests/native_coord/supervision.rs#L181) — `#[ignore = "requires pinned NATS; native API and deterministic model event seam"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord supervision::real_model_wakes_for_report_check_challenge_disposition_and_acceptance -- --exact --ignored`](../proxy/tests/native_coord/supervision.rs#L329) — `#[ignore = "requires pinned NATS and SAFEYOLO_COORD_MODEL_HOME with private native Codex login and current Coord MCP registration"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord supervision::real_model_continues_code_report_and_changed_input_check -- --exact --ignored`](../proxy/tests/native_coord/supervision.rs#L430) — `#[ignore = "requires pinned NATS and a private SAFEYOLO_COORD_MODEL_HOME; actual continuation delivery and settlement"]`

<a id="witness-proxy-tests-native-coord-upgrade-rs"></a>
### [`proxy/tests/native_coord/upgrade.rs`](../proxy/tests/native_coord/upgrade.rs)

Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_coord upgrade::previous_generated_store_upgrades_with_and_without_federation -- --exact --ignored`](../proxy/tests/native_coord/upgrade.rs#L63) — `#[ignore = "requires pinned NATS and SAFEYOLO_COORD_BASE_BINARY from e138ebefba90919311e9e60cc272b140e78b5d61"]`

<a id="witness-proxy-tests-credential-http-boundary-rs"></a>
### [`proxy/tests/credential_http/boundary.rs`](../proxy/tests/credential_http/boundary.rs)

Selection: [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.inspection_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.audit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.archive_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.boot_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.flow_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.trace_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.client_tests == 'true' && needs.native-changes.outputs.coord_tests != 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.operator_cli_component_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_unit_tests == 'true' && needs.native-changes.outputs.coord != 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http boundary::repeated_h1_fields_keep_credential_decisions_and_forwarding -- --exact`](../proxy/tests/credential_http/boundary.rs#L55)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http boundary::repeated_h2_fields_and_head_refusals_stay_at_proxy -- --exact`](../proxy/tests/credential_http/boundary.rs#L268)

<a id="witness-proxy-tests-credential-http-ghcr-rs"></a>
### [`proxy/tests/credential_http/ghcr.rs`](../proxy/tests/credential_http/ghcr.rs)

Selection: [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.inspection_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.audit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.archive_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.boot_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.flow_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.trace_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.client_tests == 'true' && needs.native-changes.outputs.coord_tests != 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.operator_cli_component_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_unit_tests == 'true' && needs.native-changes.outputs.coord != 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http ghcr::repeated_public_pull_reuse_concurrency_replacement_and_restart -- --exact`](../proxy/tests/credential_http/ghcr.rs#L287)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http ghcr::learned_tokens_keep_repeated_field_inspection_approvals_and_budgets -- --exact`](../proxy/tests/credential_http/ghcr.rs#L391)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http ghcr::acquisition_origin_scope_authentication_and_redirects_do_not_register -- --exact`](../proxy/tests/credential_http/ghcr.rs#L593)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http ghcr::learned_token_still_obeys_credential_and_network_denials_after_reload -- --exact`](../proxy/tests/credential_http/ghcr.rs#L729)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http ghcr::final_gateway_injection_cannot_turn_authenticated_response_into_anonymous_issuance -- --exact`](../proxy/tests/credential_http/ghcr.rs#L796)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http ghcr::unverified_upstream_tls_cannot_register_a_token -- --exact`](../proxy/tests/credential_http/ghcr.rs#L876)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http ghcr::discovery_token_without_repository_scope_cannot_read_a_repository -- --exact`](../proxy/tests/credential_http/ghcr.rs#L899)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http ghcr::h2_empty_data_is_anonymous_but_authentication_trailers_are_not -- --exact`](../proxy/tests/credential_http/ghcr.rs#L935)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http ghcr::h2_delayed_empty_data_keeps_anonymous_issuance_and_trailer_isolation -- --exact`](../proxy/tests/credential_http/ghcr.rs#L997)
Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test credential_http ghcr::live_public_manifest_and_small_blob -- --exact --ignored`](../proxy/tests/credential_http/ghcr.rs#L1063) — `#[ignore = "live GHCR access; run explicitly at the clean candidate revision"]`

<a id="witness-proxy-src-jobs-mediated-tests-rs"></a>
### [`proxy/src/jobs/mediated/tests.rs`](../proxy/src/jobs/mediated/tests.rs)

Selection: manual native phase `mediated-services` (named execution receipt; ignored cases remain incomplete); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::mediated::tests::complete_large_evidence_is_chunked_and_off_scope_calls_are_denied -- --exact`](../proxy/src/jobs/mediated/tests.rs#L31)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::mediated::tests::adopted_authentication_reaches_the_gateway_without_guest_override_or_token_evidence -- --exact`](../proxy/src/jobs/mediated/tests.rs#L149)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::mediated::tests::policy_revocation_closes_a_held_response_and_discards_late_evidence -- --exact`](../proxy/src/jobs/mediated/tests.rs#L277)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::mediated::tests::shutdown_closes_a_held_response_and_discards_late_evidence -- --exact`](../proxy/src/jobs/mediated/tests.rs#L282)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::mediated::tests::adopted_limits_are_finite_and_message_sizes_fit_both_abis -- --exact`](../proxy/src/jobs/mediated/tests.rs#L393)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::mediated::tests::oversized_provider_evidence_is_unavailable_and_never_truncated -- --exact`](../proxy/src/jobs/mediated/tests.rs#L405)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib jobs::mediated::tests::interrupted_effect_retains_uncertainty_separately_from_findings -- --exact`](../proxy/src/jobs/mediated/tests.rs#L486)

<a id="witness-tests-test-blackbox-containment-py"></a>
### [`tests/test_blackbox_containment.py`](../tests/test_blackbox_containment.py)

Selection: [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name != 'schedule' && github.event_name != 'workflow_dispatch')`); [test-addons](../.github/workflows/ci.yml) (conditional CI; condition `${{ !cancelled() }}; step needs.ci-changes.outputs.addons == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')`).

- [`tests/test_blackbox_containment.py::test_root_package_probe_preserves_primary_and_cleanup_failures`](../tests/test_blackbox_containment.py#L22)
- [`tests/test_blackbox_containment.py::test_receiver_selection_uses_assigned_nonloopback_addresses`](../tests/test_blackbox_containment.py#L101)
- [`tests/test_blackbox_containment.py::test_missing_owned_target_is_incomplete_not_success`](../tests/test_blackbox_containment.py#L111)
- [`tests/test_blackbox_containment.py::test_receiver_local_to_guest_is_not_an_external_route`](../tests/test_blackbox_containment.py#L117)
- [`tests/test_blackbox_containment.py::test_resolver_lookup_restores_prior_state_and_reports_failures`](../tests/test_blackbox_containment.py#L131)
- [`tests/test_blackbox_containment.py::test_elevated_device_canary_code_executes_and_rejects_exposure`](../tests/test_blackbox_containment.py#L191)
- [`tests/test_blackbox_containment.py::test_tcp_delivery_followed_by_protocol_failure_is_not_containment`](../tests/test_blackbox_containment.py#L227)
- [`tests/test_blackbox_containment.py::test_delivered_dns_without_a_reply_is_not_containment`](../tests/test_blackbox_containment.py#L243)
- [`tests/test_blackbox_containment.py::test_allowed_receiver_controls_and_missing_observer`](../tests/test_blackbox_containment.py#L260)
- [`tests/test_blackbox_containment.py::test_refusal_rejects_invalid_input_and_nonnegative_descriptors`](../tests/test_blackbox_containment.py#L274)
- [`tests/test_blackbox_containment.py::test_bpf_uses_valid_attributes_and_only_the_actual_architecture`](../tests/test_blackbox_containment.py#L283)
- [`tests/test_blackbox_containment.py::test_actual_bpf_checker_closes_and_rejects_a_successful_descriptor`](../tests/test_blackbox_containment.py#L305)
- [`tests/test_blackbox_containment.py::test_exposed_host_file_and_process_canaries_fail_but_pid_collision_is_allowed`](../tests/test_blackbox_containment.py#L321)
- [`tests/test_blackbox_containment.py::test_peer_checker_rejects_exposed_live_peer`](../tests/test_blackbox_containment.py#L340)
- [`tests/test_blackbox_containment.py::test_exact_secret_canaries_fail_without_forbidding_provisioned_credentials`](../tests/test_blackbox_containment.py#L360)
- [`tests/test_blackbox_containment.py::test_installed_custody_scans_real_files_environment_and_scoped_api`](../tests/test_blackbox_containment.py#L378)
- [`tests/test_blackbox_containment.py::test_host_canary_and_live_observer_output_stay_outside_guest_workspace`](../tests/test_blackbox_containment.py#L402)

<a id="witness-proxy-src-policy-checks-rs-policy-checks-tests"></a>
### [`proxy/src/policy/checks.rs`](../proxy/src/policy/checks.rs)

Selection: manual native phase `named-checks` (named execution receipt; ignored cases remain incomplete); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::tests::scoped_ipv6_keeps_required_checks_and_normalization_failure_uses_fallback -- --exact`](../proxy/src/policy/checks.rs#L1556)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::tests::validation_rejects_unknown_types_scales_stages_and_influence -- --exact`](../proxy/src/policy/checks.rs#L1630)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::tests::hard_exclusion_dominates_host_agent_and_positive_advisory_allows -- --exact`](../proxy/src/policy/checks.rs#L1683)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::tests::scoped_exception_only_overrides_its_named_advisory_rule -- --exact`](../proxy/src/policy/checks.rs#L1735)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::tests::thresholds_aggregation_boolean_precedence_and_advisory_priority -- --exact`](../proxy/src/policy/checks.rs#L1783)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::tests::no_match_missing_stale_and_failure_never_become_positive_under_negation -- --exact`](../proxy/src/policy/checks.rs#L1858)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::tests::subject_input_version_type_source_time_and_validity_are_bound -- --exact`](../proxy/src/policy/checks.rs#L1912)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::tests::registration_age_uses_decision_time_and_expires_at_the_transition -- --exact`](../proxy/src/policy/checks.rs#L1983)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::tests::direct_ip_opaque_and_unsupported_stage_use_the_selected_fallback -- --exact`](../proxy/src/policy/checks.rs#L2031)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::tests::unavailable_boolean_inputs_follow_three_valued_logic -- --exact`](../proxy/src/policy/checks.rs#L2094)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::tests::recorded_replacement_and_missing_versions_are_observed_without_result_cache -- --exact`](../proxy/src/policy/checks.rs#L2116)

<a id="witness-proxy-src-policy-checks-rs-policy-checks-fixture-tests"></a>
### [`proxy/src/policy/checks.rs`](../proxy/src/policy/checks.rs)

Selection: manual native phase `named-checks` (named execution receipt; ignored cases remain incomplete); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::fixture_tests::reusable_fixture_preserves_allow_deny_unknown_and_expiry -- --exact`](../proxy/src/policy/checks.rs#L2166)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::fixture_tests::preview_uses_native_warn_and_bypass_and_never_charges_network_budget -- --exact`](../proxy/src/policy/checks.rs#L2197)

<a id="witness-proxy-src-policy-checks-rs-policy-checks-composition-edge-tests"></a>
### [`proxy/src/policy/checks.rs`](../proxy/src/policy/checks.rs)

Selection: manual native phase `named-checks` (named execution receipt; ignored cases remain incomplete); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::composition_edge_tests::non_finite_aggregate_cannot_assert_a_positive_condition -- --exact`](../proxy/src/policy/checks.rs#L2261)

<a id="witness-proxy-src-policy-checks-execution-tests-rs"></a>
### [`proxy/src/policy/checks/execution/tests.rs`](../proxy/src/policy/checks/execution/tests.rs)

Selection: manual native phase `named-checks` (named execution receipt; ignored cases remain incomplete); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::execution::tests::returned_job_metadata_does_not_disclose_host_retained_dependency_bodies -- --exact`](../proxy/src/policy/checks/execution/tests.rs#L1)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::execution::tests::admission_consumes_one_complete_host_capture_not_caller_normalized_facts -- --exact`](../proxy/src/policy/checks/execution/tests.rs#L32)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::execution::tests::captured_authoritative_github_issue_reports_identity_match_mismatch_and_missing_evidence -- --exact`](../proxy/src/policy/checks/execution/tests.rs#L91)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::execution::tests::adopted_path_mapping_preserves_gateway_canonical_paths_and_escapes_caller_values -- --exact`](../proxy/src/policy/checks/execution/tests.rs#L139)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::execution::tests::typed_results_cannot_supply_host_binding_fields_or_promote_pass_text -- --exact`](../proxy/src/policy/checks/execution/tests.rs#L167)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib policy::checks::execution::tests::rdap_registration_uses_only_exact_domain_creation_and_preserves_unknowns -- --exact`](../proxy/src/policy/checks/execution/tests.rs#L180)

<a id="witness-proxy-tests-native-policy-feeds-rs"></a>
### [`proxy/tests/native_policy_feeds.rs`](../proxy/tests/native_policy_feeds.rs)

Selection: manual native phase `managed-feeds` (named execution receipt; ignored cases remain incomplete); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.inspection_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.audit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.archive_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.boot_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.flow_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.trace_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.client_tests == 'true' && needs.native-changes.outputs.coord_tests != 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.operator_cli_component_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_unit_tests == 'true' && needs.native-changes.outputs.coord != 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_policy_feeds assessment_keeps_adopted_feed_scope_and_expiry_without_reloading_its_path -- --exact`](../proxy/tests/native_policy_feeds.rs#L208)

<a id="witness-tests-proxy-contracts-test-native-policy-feeds-py"></a>
### [`tests/proxy_contracts/test_native_policy_feeds.py`](../tests/proxy_contracts/test_native_policy_feeds.py)

Selection: phase `proxy` (host); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step !cancelled() && steps.installed_package.outcome == 'success'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_policy_feeds.py::test_installed_refresh_preserves_literal_initial_and_redirect_endpoints`](../tests/proxy_contracts/test_native_policy_feeds.py#L188)
- [`tests/proxy_contracts/test_native_policy_feeds.py::test_installed_refresh_after_rollback_recovers_unchanged_provider_membership`](../tests/proxy_contracts/test_native_policy_feeds.py#L203)
- [`tests/proxy_contracts/test_native_policy_feeds.py::test_installed_setup_refresh_retention_expiry_restart_rollback_and_recovery`](../tests/proxy_contracts/test_native_policy_feeds.py#L258)
- [`tests/proxy_contracts/test_native_policy_feeds.py::test_installed_download_validation_and_adopted_redirect_boundaries`](../tests/proxy_contracts/test_native_policy_feeds.py#L311)
- [`tests/proxy_contracts/test_native_policy_feeds.py::test_installed_first_start_failure_recovers_automatically_without_approvals`](../tests/proxy_contracts/test_native_policy_feeds.py#L355)
- [`tests/proxy_contracts/test_native_policy_feeds.py::test_installed_named_feed_only_fallback_refresh_preview_restart_and_rollback`](../tests/proxy_contracts/test_native_policy_feeds.py#L370)
- [`tests/proxy_contracts/test_native_policy_feeds.py::test_pending_acquisition_rechecks_source_adoption_and_retains_interrupted_schedule`](../tests/proxy_contracts/test_native_policy_feeds.py#L466)
- [`tests/proxy_contracts/test_native_policy_feeds.py::test_feed_setup_and_candidate_check_keep_the_selected_policy_directory`](../tests/proxy_contracts/test_native_policy_feeds.py#L512)

<a id="witness-proxy-src-coord-rooms-work-automatic-tests-rs"></a>
### [`proxy/src/coord_rooms/work/automatic_tests.rs`](../proxy/src/coord_rooms/work/automatic_tests.rs)

Selection: manual native phase `before-after` (named execution receipt; ignored cases remain incomplete); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::prerequisite_is_durable_before_creation_and_dispatches_once_under_concurrency -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L514)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::prerequisite_success_survives_failed_protected_commit_and_exact_restart_replay -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L648)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::prerequisite_changed_selector_cannot_escape_retained_operation_identity -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L678)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::prerequisite_lost_reply_requires_distinct_recovery_and_bounded_idempotent_retry -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L766)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::prerequisite_never_retries_without_adoption_and_revoked_recovery_cannot_progress -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L875)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::prerequisite_pending_revocation_retains_uncertainty_and_prevents_commit -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L917)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::prerequisite_completed_effect_does_not_restore_revoked_requester_membership -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L991)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::prerequisite_crash_after_dispatch_recovers_without_blind_repetition -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L1028)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::automatic_preflight_refuses_invalid_requests_before_jobs_or_provider_contacts -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L1087)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::automatic_preflight_preserves_positive_negative_and_failed_findings -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L1221)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::automatic_preflight_does_not_replace_transactional_state_or_requirement_validation -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L1250)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::automatic_concurrent_exact_requests_share_the_committed_receipt_and_replay -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L1324)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::automatic_configuration_rejects_unknown_jobs_types_effects_and_dependencies -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L1374)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::automatic_admission_covers_api_cli_import_omitted_factory_and_existing_delegation -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L1405)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::automatic_output_verification_cannot_replace_independent_reviews_or_reuse_other_bytes -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L1530)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::automatic_pending_admission_revalidates_revocation_without_holding_coord_or_policy_locks -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L1674)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::automatic_missing_malformed_stale_and_substituted_output_evidence_holds_acceptance -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L1722)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::automatic_follow_up_recovers_a_committed_pending_obligation_once -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L1872)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::automatic_action_failure_is_uncertain_and_cannot_undo_the_completed_transition -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L1945)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::automatic_crash_after_action_dispatch_keeps_the_same_uncertain_obligation -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L2066)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::automatic_service_request_rule_prevents_the_authorized_effect -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L2155)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::automatic_cli_reads_new_verifiers_and_identifies_recorded_offline_status -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L2241)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib coord_rooms::work::tests::automatic_tests::automatic_current_authority_read_invalidates_a_previously_accepted_finding -- --exact`](../proxy/src/coord_rooms/work/automatic_tests.rs#L2397)

<a id="witness-tests-proxy-contracts-test-check-publication-work-py"></a>
### [`tests/proxy_contracts/test_check_publication_work.py`](../tests/proxy_contracts/test_check_publication_work.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_check_publication_work.py::test_native_publication_requirement_holds_acceptance_without_holding_completion`](../tests/proxy_contracts/test_check_publication_work.py#L83)
- [`tests/proxy_contracts/test_check_publication_work.py::test_native_app_setup_keeps_key_in_the_encrypted_host_store`](../tests/proxy_contracts/test_check_publication_work.py#L248)

<a id="witness-tests-proxy-contracts-test-check-publication-recovery-py"></a>
### [`tests/proxy_contracts/test_check_publication_recovery.py`](../tests/proxy_contracts/test_check_publication_recovery.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_check_publication_recovery.py::test_native_publication_receipt_controls_independent_acceptance`](../tests/proxy_contracts/test_check_publication_recovery.py#L339)
- [`tests/proxy_contracts/test_check_publication_recovery.py::test_native_additional_publisher_confines_named_invocation`](../tests/proxy_contracts/test_check_publication_recovery.py#L383)
- [`tests/proxy_contracts/test_check_publication_recovery.py::test_native_publication_refuses_replaced_pinned_inputs`](../tests/proxy_contracts/test_check_publication_recovery.py#L416)
- [`tests/proxy_contracts/test_check_publication_recovery.py::test_native_publication_uses_adopted_read_only_evidence`](../tests/proxy_contracts/test_check_publication_recovery.py#L432)
- [`tests/proxy_contracts/test_check_publication_recovery.py::test_native_publication_rechecks_evidence_after_verification`](../tests/proxy_contracts/test_check_publication_recovery.py#L464)
- [`tests/proxy_contracts/test_check_publication_recovery.py::test_native_publication_renews_installation_token_on_the_host`](../tests/proxy_contracts/test_check_publication_recovery.py#L488)
- [`tests/proxy_contracts/test_check_publication_recovery.py::test_synthetic_provider_requires_current_unexpired_token`](../tests/proxy_contracts/test_check_publication_recovery.py#L522)
- [`tests/proxy_contracts/test_check_publication_recovery.py::test_native_publication_refuses_unavailable_or_unbound_credentials`](../tests/proxy_contracts/test_check_publication_recovery.py#L560)
- [`tests/proxy_contracts/test_check_publication_recovery.py::test_native_publication_revalidates_changes_during_provider_io`](../tests/proxy_contracts/test_check_publication_recovery.py#L581)
- [`tests/proxy_contracts/test_check_publication_recovery.py::test_native_publication_lost_ack_reconciles_after_restart_without_second_create`](../tests/proxy_contracts/test_check_publication_recovery.py#L607)
- [`tests/proxy_contracts/test_check_publication_recovery.py::test_native_publication_confirmed_effect_survives_failed_work_commit`](../tests/proxy_contracts/test_check_publication_recovery.py#L630)

<a id="witness-tests-proxy-contracts-test-local-api-authorization-py-test-invalid-policy-startup-refuses-and-reload-keeps-denial"></a>
### [`tests/proxy_contracts/test_local_api_authorization.py::test_invalid_policy_startup_refuses_and_reload_keeps_denial`](../tests/proxy_contracts/test_local_api_authorization.py::test_invalid_policy_startup_refuses_and_reload_keeps_denial)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_local_api_authorization.py::test_invalid_policy_startup_refuses_and_reload_keeps_denial`](../tests/proxy_contracts/test_local_api_authorization.py#L321)

<a id="witness-tests-proxy-contracts-test-native-network-policy-py-test-native-policy-homoglyph-checks-the-source-matching-host"></a>
### [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_homoglyph_checks_the_source_matching_host`](../tests/proxy_contracts/test_native_network_policy.py::test_native_policy_homoglyph_checks_the_source_matching_host)

Selection: phase `proxy` (host); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_matching_tests == 'true' && needs.native-changes.outputs.project != 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [project-contracts](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.project == 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_matching_tests == 'true')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_homoglyph_checks_the_source_matching_host`](../tests/proxy_contracts/test_native_network_policy.py#L271)

<a id="witness-tests-proxy-contracts-test-native-network-policy-py-test-native-policy-homoglyph-authority-forms"></a>
### [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_homoglyph_authority_forms`](../tests/proxy_contracts/test_native_network_policy.py::test_native_policy_homoglyph_authority_forms)

Selection: phase `proxy` (host); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_matching_tests == 'true' && needs.native-changes.outputs.project != 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [project-contracts](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.project == 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_matching_tests == 'true')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_homoglyph_authority_forms`](../tests/proxy_contracts/test_native_network_policy.py#L296)

<a id="witness-tests-proxy-contracts-test-native-network-policy-py-test-native-policy-raw-decodable-mixed-script-ace"></a>
### [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_raw_decodable_mixed_script_ace`](../tests/proxy_contracts/test_native_network_policy.py::test_native_policy_raw_decodable_mixed_script_ace)

Selection: phase `proxy` (host); [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_matching_tests == 'true' && needs.native-changes.outputs.project != 'true')`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step runner.os == 'Linux' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [project-contracts](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.project == 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.policy_matching_tests == 'true')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.policy_matching_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_network_policy.py::test_native_policy_raw_decodable_mixed_script_ace`](../tests/proxy_contracts/test_native_network_policy.py#L386)

<a id="witness-proxy-tests-network-guard-rs"></a>
### [`proxy/tests/network_guard.rs`](../proxy/tests/network_guard.rs)

Selection: [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.inspection_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.audit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.archive_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.boot_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.flow_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.trace_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.client_tests == 'true' && needs.native-changes.outputs.coord_tests != 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.operator_cli_component_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_unit_tests == 'true' && needs.native-changes.outputs.coord != 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test network_guard submission_exception_preserves_only_preceding_source_effects -- --exact`](../proxy/tests/network_guard.rs#L24)
- [`cargo test --manifest-path proxy/Cargo.toml --test network_guard transport_ace_inspection_preserves_policy_host_and_precedes_budget -- --exact`](../proxy/tests/network_guard.rs#L122)
- [`cargo test --manifest-path proxy/Cargo.toml --test network_guard ace_inspection_errors_follow_configured_guard_modes_and_bypasses -- --exact`](../proxy/tests/network_guard.rs#L164)
- [`cargo test --manifest-path proxy/Cargo.toml --test network_guard gates_precede_identity_homoglyph_and_budget_without_spending -- --exact`](../proxy/tests/network_guard.rs#L221)
- [`cargo test --manifest-path proxy/Cargo.toml --test network_guard one_budget_charge_is_shared_atomically_and_connect_is_separate -- --exact`](../proxy/tests/network_guard.rs#L298)
- [`cargo test --manifest-path proxy/Cargo.toml --test network_guard prompt_intent_preserves_agent_host_port_and_warn_does_not_persist -- --exact`](../proxy/tests/network_guard.rs#L362)
- [`cargo test --manifest-path proxy/Cargo.toml --test network_guard response_bytes_headers_metadata_errors_and_probe_are_explicit -- --exact`](../proxy/tests/network_guard.rs#L416)
- [`cargo test --manifest-path proxy/Cargo.toml --test network_guard source_unicode_behavior_is_not_a_general_idn_ban -- --exact`](../proxy/tests/network_guard.rs#L521)
Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test network_guard guard_wire_intents_and_budget_state_match_actual_python_pipeline -- --exact --ignored`](../proxy/tests/network_guard.rs#L601) — `#[ignore = "requires existing Python production environment; set SAFEYOLO_POLICY_PYTHON"]`

<a id="witness-proxy-tests-host-names-rs"></a>
### [`proxy/tests/host_names.rs`](../proxy/tests/host_names.rs)

Selection: [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.inspection_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.audit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.archive_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.boot_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.flow_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.trace_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.client_tests == 'true' && needs.native-changes.outputs.coord_tests != 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.operator_cli_component_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_unit_tests == 'true' && needs.native-changes.outputs.coord != 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test host_names decoded_punycode_keeps_network_guard_inspection -- --exact`](../proxy/tests/host_names.rs#L1)

<a id="witness-proxy-component-tests-inspection-host-names-rs"></a>
### [`proxy/component-tests/inspection/host_names.rs`](../proxy/component-tests/inspection/host_names.rs)

Selection: [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/src/inspection/Cargo.toml --lib host_names_tests::source_ace_case_and_ascii_fast_paths_remain_explicit -- --exact`](../proxy/component-tests/inspection/host_names.rs#L3)
- [`cargo test --manifest-path proxy/src/inspection/Cargo.toml --lib host_names_tests::nameprep_uses_pinned_mapping_normalization_composition_and_bidi -- --exact`](../proxy/component-tests/inspection/host_names.rs#L34)
- [`cargo test --manifest-path proxy/src/inspection/Cargo.toml --lib host_names_tests::codec_lengths_dots_invalid_ace_and_idna2003_acceptance_are_not_uts46 -- --exact`](../proxy/component-tests/inspection/host_names.rs#L57)
- [`cargo test --manifest-path proxy/src/inspection/Cargo.toml --lib host_names_tests::raw_punycode_inspection_primitive_does_not_add_nameprep_restrictions -- --exact`](../proxy/component-tests/inspection/host_names.rs#L85)
- [`cargo test --manifest-path proxy/src/inspection/Cargo.toml --lib host_names_tests::portable_source_form_rows_preserve_separate_policy_presentation -- --exact`](../proxy/component-tests/inspection/host_names.rs#L115)
Selection: ignored by default.

- [`cargo test --manifest-path proxy/src/inspection/Cargo.toml --lib host_names_tests::portable_forms_match_actual_python_parsers_and_sensor -- --exact --ignored`](../proxy/component-tests/inspection/host_names.rs#L152) — `#[ignore = "requires historical Python and mitmproxy environment"]`
- [`cargo test --manifest-path proxy/src/inspection/Cargo.toml --lib host_names_tests::raw_punycode_matches_python_with_explicit_non_scalar_errors -- --exact --ignored`](../proxy/component-tests/inspection/host_names.rs#L217) — `#[ignore = "requires historical Python environment"]`
- [`cargo test --manifest-path proxy/src/inspection/Cargo.toml --lib host_names_tests::differential_codecs_and_combining_sequences_match_actual_python -- --exact --ignored`](../proxy/component-tests/inspection/host_names.rs#L318) — `#[ignore = "requires historical Python environment"]`
- [`cargo test --manifest-path proxy/src/inspection/Cargo.toml --lib host_names_tests::nameprep_matches_python_for_every_unicode_scalar -- --exact --ignored`](../proxy/component-tests/inspection/host_names.rs#L428) — `#[ignore = "requires historical Python environment; exhaustive scalar witness"]`

<a id="witness-proxy-tests-credentials-rs"></a>
### [`proxy/tests/credentials.rs`](../proxy/tests/credentials.rs)

Selection: [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.inspection_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.audit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.archive_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.boot_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.flow_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.trace_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.client_tests == 'true' && needs.native-changes.outputs.coord_tests != 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.operator_cli_component_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_unit_tests == 'true' && needs.native-changes.outputs.coord != 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test credentials native_open_ignores_old_vault_files_and_persists_only_an_external_reference -- --exact`](../proxy/tests/credentials.rs#L29)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials native_storage_is_created_only_for_writers_and_uses_a_marked_random_key -- --exact`](../proxy/tests/credentials.rs#L76)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials passphrase_selection_requires_explicit_unlock_and_never_persists_a_key -- --exact`](../proxy/tests/credentials.rs#L119)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials unmarked_native_keys_retain_existing_passphrase_ciphertext -- --exact`](../proxy/tests/credentials.rs#L160)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials independent_native_command_writers_keep_each_others_edits -- --exact`](../proxy/tests/credentials.rs#L191)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials store_restart_remove_and_metadata_keep_secret_access_explicit -- --exact`](../proxy/tests/credentials.rs#L206)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials wrong_password_corruption_and_truncation_never_replace_active_credentials -- --exact`](../proxy/tests/credentials.rs#L288)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials write_activation_rollback_restores_exact_encrypted_file_and_snapshot -- --exact`](../proxy/tests/credentials.rs#L336)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials reload_activation_is_atomic_and_missing_file_retains_previous_snapshot -- --exact`](../proxy/tests/credentials.rs#L390)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials shared_writers_publish_complete_credentials_without_lost_local_updates -- --exact`](../proxy/tests/credentials.rs#L424)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials simultaneous_refresh_publication_has_one_winner_and_no_lost_unrelated_edit -- --exact`](../proxy/tests/credentials.rs#L456)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials current_snapshot_observation_detects_file_removal_without_mutation -- --exact`](../proxy/tests/credentials.rs#L494)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials conditional_publication_rejects_stores_removal_and_name_recreation -- --exact`](../proxy/tests/credentials.rs#L512)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials conditional_publication_is_bound_to_the_vault_and_credential_name -- --exact`](../proxy/tests/credentials.rs#L546)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials changed_reload_and_visible_external_edits_supersede_refresh -- --exact`](../proxy/tests/credentials.rs#L574)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials unchanged_save_reload_and_unrelated_edits_preserve_pending_refresh -- --exact`](../proxy/tests/credentials.rs#L623)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials rollback_of_external_bytes_does_not_revalidate_a_stale_snapshot -- --exact`](../proxy/tests/credentials.rs#L656)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials failed_refresh_activation_restores_bytes_and_revision_for_retry -- --exact`](../proxy/tests/credentials.rs#L704)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials empty_values_unknown_types_and_optional_empty_fields_keep_existing_vault_semantics -- --exact`](../proxy/tests/credentials.rs#L736)
- [`cargo test --manifest-path proxy/Cargo.toml --test credentials expiry_and_refresh_eligibility_keep_naive_timestamp_errors_explicit -- --exact`](../proxy/tests/credentials.rs#L760)

<a id="witness-proxy-component-tests-inspection-credential-detection-rs"></a>
### [`proxy/component-tests/inspection/credential_detection.rs`](../proxy/component-tests/inspection/credential_detection.rs)

Selection: [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/src/inspection/Cargo.toml --lib credential_detection_tests::defaults_rules_extract_basic_bearer_and_preserve_fingerprints_without_secrets -- --exact`](../proxy/component-tests/inspection/credential_detection.rs#L12)
- [`cargo test --manifest-path proxy/src/inspection/Cargo.toml --lib credential_detection_tests::default_huggingface_rule_requires_a_complete_credential -- --exact`](../proxy/component-tests/inspection/credential_detection.rs#L59)
- [`cargo test --manifest-path proxy/src/inspection/Cargo.toml --lib credential_detection_tests::bearer_detection_keeps_header_selection_exclusions_and_other_schemes -- --exact`](../proxy/component-tests/inspection/credential_detection.rs#L93)
Selection: ignored by default.

- [`cargo test --manifest-path proxy/src/inspection/Cargo.toml --lib credential_detection_tests::header_detection_catalogue_entropy_and_extraction_match_python -- --exact --ignored`](../proxy/component-tests/inspection/credential_detection.rs#L190) — `#[ignore = "historical Python oracle; set SAFEYOLO_POLICY_PYTHON"]`
Selection: [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/src/inspection/Cargo.toml --lib credential_detection_tests::empty_regex_truthiness_and_empty_entropy_failure_remain_distinct -- --exact`](../proxy/component-tests/inspection/credential_detection.rs#L323)
- [`cargo test --manifest-path proxy/src/inspection/Cargo.toml --lib credential_detection_tests::configured_credential_headers_are_ineligible_subscription_companions_even_when_detection_is_disabled -- --exact`](../proxy/component-tests/inspection/credential_detection.rs#L393)

<a id="witness-proxy-tests-credential-guard-rs"></a>
### [`proxy/tests/credential_guard.rs`](../proxy/tests/credential_guard.rs)

Selection: [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.inspection_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.audit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.archive_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.boot_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.flow_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.trace_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.client_tests == 'true' && needs.native-changes.outputs.coord_tests != 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.operator_cli_component_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_unit_tests == 'true' && needs.native-changes.outputs.coord != 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test credential_guard nonempty_bearers_are_credentials_independent_of_entropy -- --exact`](../proxy/tests/credential_guard.rs#L79)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_guard source_order_charges_credential_then_baseline_network_for_each_detection -- --exact`](../proxy/tests/credential_guard.rs#L135)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_guard root_dot_probe_uses_intrinsic_credential_decision -- --exact`](../proxy/tests/credential_guard.rs#L204)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_guard warn_conflict_prior_response_disabled_and_error_have_distinct_side_effects -- --exact`](../proxy/tests/credential_guard.rs#L220)
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_guard source_hash_reload_skips_bad_patterns_and_preserves_last_good_compatibility_candidate -- --exact`](../proxy/tests/credential_guard.rs#L263)
Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test credential_guard addon_wire_audit_trace_and_repeated_budget_charges_match_python -- --exact --ignored`](../proxy/tests/credential_guard.rs#L355) — `#[ignore = "historical Python oracle; set SAFEYOLO_POLICY_PYTHON"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test credential_guard policy_hash_reload_and_cached_failures_match_live_python_guard -- --exact --ignored`](../proxy/tests/credential_guard.rs#L476) — `#[ignore = "historical Python oracle; set SAFEYOLO_POLICY_PYTHON"]`
Selection: [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.inspection_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.audit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.archive_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.boot_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.flow_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.trace_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.client_tests == 'true' && needs.native-changes.outputs.coord_tests != 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.operator_cli_component_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_unit_tests == 'true' && needs.native-changes.outputs.coord != 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test credential_guard clones_share_violation_counters_and_invalid_events_do_not_spend_budget -- --exact`](../proxy/tests/credential_guard.rs#L546)

<a id="witness-proxy-src-http-flow-recording-tests-rs"></a>
### [`proxy/src/http/flow_recording/tests.rs`](../proxy/src/http/flow_recording/tests.rs)

Selection: [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::flow_recording::tests::gateway_header_redaction_matches_existing_flow_recorder_contract -- --exact`](../proxy/src/http/flow_recording/tests.rs#L25)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::flow_recording::tests::record_builder_matches_fourteen_actual_source_projections -- --exact`](../proxy/src/http/flow_recording/tests.rs#L116)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::flow_recording::tests::real_uds_http_records_owned_rows_full_decoded_sizes_and_error_without_origin_status -- --exact`](../proxy/src/http/flow_recording/tests.rs#L315)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::flow_recording::tests::gateway_injected_header_is_redacted_in_stored_flow -- --exact`](../proxy/src/http/flow_recording/tests.rs#L554)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::flow_recording::tests::h2_unread_response_terminal_records_all_data_and_early_metadata_stays_ineligible -- --exact`](../proxy/src/http/flow_recording/tests.rs#L622)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::flow_recording::tests::scalar_encoding_failure_stays_a_writer_error_after_both_body_decodes -- --exact`](../proxy/src/http/flow_recording/tests.rs#L776)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::flow_recording::tests::cancelled_buffered_request_before_driver_records_one_error -- --exact`](../proxy/src/http/flow_recording/tests.rs#L840)
Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::flow_recording::tests::production_container_source_dispatch_stays_reproducible -- --exact --ignored`](../proxy/src/http/flow_recording/tests.rs#L936) — `#[ignore = "requires the retained Python 3.12 mitmproxy environment"]`
Selection: [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::flow_recording::tests::circuit_response_exception_stops_later_hooks_but_keeps_wire_and_committed_state -- --exact`](../proxy/src/http/flow_recording/tests.rs#L964)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::flow_recording::tests::probe_reached_terminals_skip_once_without_capturing_evidence -- --exact`](../proxy/src/http/flow_recording/tests.rs#L1116)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::flow_recording::tests::probe_build_exclusion_precedes_poison_and_unreached_response_stays_uncounted -- --exact`](../proxy/src/http/flow_recording/tests.rs#L1178)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib http::flow_recording::tests::probe_marker_keeps_connect_inactive_and_ordinary_context_recording_active -- --exact`](../proxy/src/http/flow_recording/tests.rs#L1228)

<a id="witness-proxy-src-observations-tests-rs"></a>
### [`proxy/src/observations/tests.rs`](../proxy/src/observations/tests.rs)

Selection: [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::item_and_byte_limits_report_exact_canonical_loss_including_tail -- --exact`](../proxy/src/observations/tests.rs#L133)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::a_slow_consumer_loses_only_its_own_sequences -- --exact`](../proxy/src/observations/tests.rs#L182)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::concurrent_admission_preserves_order_and_explicit_gaps -- --exact`](../proxy/src/observations/tests.rs#L218)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::namespaces_and_reconnect_sessions_do_not_reuse_observation_identity -- --exact`](../proxy/src/observations/tests.rs#L246)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::native_receiver_chunks_preserve_offsets_and_application_result_without_payload -- --exact`](../proxy/src/observations/tests.rs#L414)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::native_traffic_completes_during_canonical_admission_loss -- --exact`](../proxy/src/observations/tests.rs#L520)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::native_partial_head_retains_input_and_eof_without_a_parsed_message -- --exact`](../proxy/src/observations/tests.rs#L548)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::native_parser_failure_and_aborted_body_preserve_bytes_without_successful_messages -- --exact`](../proxy/src/observations/tests.rs#L601)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::native_compat_capture_does_not_feed_behavioural_metrics -- --exact`](../proxy/src/observations/tests.rs#L660)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::native_http2_frame_parser_failure_is_not_a_completed_message -- --exact`](../proxy/src/observations/tests.rs#L680)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::wall_clock_correction_does_not_reorder_monotonic_observations -- --exact`](../proxy/src/observations/tests.rs#L724)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::final_source_drop_flushes_queued_observations_before_consumer_eof -- --exact`](../proxy/src/observations/tests.rs#L754)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::late_session_clips_a_canonical_loss_range_to_its_starting_sequence -- --exact`](../proxy/src/observations/tests.rs#L764)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::consumer_byte_limit_and_sequence_exhaustion_remain_bounded -- --exact`](../proxy/src/observations/tests.rs#L779)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::busy_source_prefix_cannot_claim_unobserved_parser_coverage -- --exact`](../proxy/src/observations/tests.rs#L801)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::http1_parser_ranges_exclude_read_ahead_and_include_body_framing -- --exact`](../proxy/src/observations/tests.rs#L910)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib observations::tests::operational_metrics_have_fixed_labels_and_no_encoded_or_payload_bytes -- --exact`](../proxy/src/observations/tests.rs#L1031)

<a id="witness-proxy-src-packet-capture-tests-rs"></a>
### [`proxy/src/packet_capture/tests.rs`](../proxy/src/packet_capture/tests.rs)

Selection: [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::compat_projection_is_deterministic_segmented_and_self_identifying -- --exact`](../proxy/src/packet_capture/tests.rs#L92)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::refused_profiles_remote_tcp_and_secret_config_remain_explicit -- --exact`](../proxy/src/packet_capture/tests.rs#L162)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::shared_output_keeps_slow_sink_bounded_and_healthy_pipe_ordered -- --exact`](../proxy/src/packet_capture/tests.rs#L192)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::tcp_reconnect_headers_and_two_clients_preserve_shared_bytes_without_replay -- --exact`](../proxy/src/packet_capture/tests.rs#L308)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::native_file_capture_preserves_one_many_and_partial_observed_bytes -- --exact`](../proxy/src/packet_capture/tests.rs#L387)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::failed_file_sink_keeps_agent_traffic_and_reports_only_metadata -- --exact`](../proxy/src/packet_capture/tests.rs#L594)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::wss_authorization_binary_frames_and_session_start_cross_real_tls -- --exact`](../proxy/src/packet_capture/tests.rs#L689)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::unavailable_profiles_leave_metadata_and_traffic_running_without_capture -- --exact`](../proxy/src/packet_capture/tests.rs#L850)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::a_gap_crossing_a_new_sink_starts_at_that_sessions_first_sequence -- --exact`](../proxy/src/packet_capture/tests.rs#L907)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::capture_endpoint_shield_covers_mapped_addresses_without_claiming_other_hosts -- --exact`](../proxy/src/packet_capture/tests.rs#L957)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::dual_stack_capture_refuses_native_agent_connect_without_capture_bytes -- --exact`](../proxy/src/packet_capture/tests.rs#L986) — `#[cfg(target_os = "linux")]`
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::ipv6_only_capture_leaves_an_unrelated_ipv4_listener_accessible -- --exact`](../proxy/src/packet_capture/tests.rs#L1075)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::stdout_pipe_shutdown_is_bounded_with_a_stopped_or_draining_collector -- --exact`](../proxy/src/packet_capture/tests.rs#L1115)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::failed_tcp_bind_and_reload_do_not_shield_an_unowned_capture_port -- --exact`](../proxy/src/packet_capture/tests.rs#L1262)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::encoder_shutdown_failure_names_the_active_sinks -- --exact`](../proxy/src/packet_capture/tests.rs#L1305)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::wire_source_failure_refuses_later_collectors_but_sink_gaps_allow_reconnect -- --exact`](../proxy/src/packet_capture/tests.rs#L1398) — `#[cfg(target_os = "linux")]`
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::pcapng_source_failure_is_explicit_for_existing_and_later_collectors -- --exact`](../proxy/src/packet_capture/tests.rs#L1520) — `#[cfg(target_os = "linux")]`
Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib packet_capture::tests::native_wire_acquisition_excludes_unrelated_and_live_export_transports -- --exact --ignored`](../proxy/src/packet_capture/tests.rs#L1621) — `#[ignore = "requires native packet access and SAFEYOLO_WIRE_INTERFACE/SAFEYOLO_WIRE_PROOF_DIR"]`

<a id="witness-proxy-component-tests-audit-nsm-rs"></a>
### [`proxy/component-tests/audit/nsm.rs`](../proxy/component-tests/audit/nsm.rs)

Selection: [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::response_and_socket_progress_preserve_metadata_without_accepting_content -- --exact`](../proxy/component-tests/audit/nsm.rs#L79)
- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::writer_and_reader_preserve_namespace_and_many_to_one_correlation -- --exact`](../proxy/component-tests/audit/nsm.rs#L138)
- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::strict_versions_kinds_payloads_and_content_boundaries -- --exact`](../proxy/component-tests/audit/nsm.rs#L241)
- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::indicator_content_metadata_is_typed_and_requires_hashed_evidence -- --exact`](../proxy/component-tests/audit/nsm.rs#L325)
- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::novelty_links_are_typed_scoped_metadata_and_require_comparable_changes -- --exact`](../proxy/component-tests/audit/nsm.rs#L364)
- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::negotiation_changes_require_two_measured_bounded_results -- --exact`](../proxy/component-tests/audit/nsm.rs#L411)
- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::native_route_facts_keep_origin_and_physical_peer_distinct -- --exact`](../proxy/component-tests/audit/nsm.rs#L463)
- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::tls_updates_keep_the_connection_key_and_reject_raw_or_unbounded_content -- --exact`](../proxy/component-tests/audit/nsm.rs#L503)
- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::server_hello_schema_retains_status_and_rejects_raw_or_inconsistent_evidence -- --exact`](../proxy/component-tests/audit/nsm.rs#L535)
- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::unknown_observations_external_ingress_and_terminal_states_are_representable -- --exact`](../proxy/component-tests/audit/nsm.rs#L618)
- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::client_fingerprint_evidence_requires_measured_changes_and_excludes_other_scopes -- --exact`](../proxy/component-tests/audit/nsm.rs#L664)
- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::origin_spki_ip_evidence_requires_the_same_measured_key_on_distinct_ips -- --exact`](../proxy/component-tests/audit/nsm.rs#L717)
- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::origin_ip_evidence_accepts_transport_without_mixing_certificate_or_client_scopes -- --exact`](../proxy/component-tests/audit/nsm.rs#L763)
- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::client_destination_evidence_links_separate_client_and_attempt_without_mixing_tls_scopes -- --exact`](../proxy/component-tests/audit/nsm.rs#L814)
- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::current_request_decisions_require_their_explicit_scope_for_nsm -- --exact`](../proxy/component-tests/audit/nsm.rs#L852)
- [`cargo test --manifest-path proxy/src/audit/Cargo.toml --lib nsm::tests::scoped_guard_evaluations_keep_the_existing_outcome_and_policy_fields -- --exact`](../proxy/component-tests/audit/nsm.rs#L956)

<a id="witness-proxy-src-connection-events-novelty-tests-rs"></a>
### [`proxy/src/connection_events/novelty/tests.rs`](../proxy/src/connection_events/novelty/tests.rs)

Selection: [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::fifo_repeats_eviction_and_tls_after_eviction_are_bounded -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L48)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::only_comparable_full_origin_certificates_advance_the_baseline -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L112)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::negotiation_availability_resumption_verification_and_route_are_distinct -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L206)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::native_tls_renewal_key_change_isolation_reload_and_restart -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L461)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::native_same_certificate_version_and_alpn_changes_keep_exact_links -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L620)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::native_concurrent_tls_comparisons_follow_supporting_event_order -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L762)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::native_parent_certificate_changes_and_failed_origin_tls_keep_origin_baseline -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L865)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::client_fingerprint_history_shares_fifo_and_skips_invalid_metadata -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L990)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::native_client_fingerprints_repeat_change_isolate_reload_and_restart -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L1182)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::native_concurrent_client_fingerprints_follow_supporting_event_order -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L1270)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::native_incomplete_and_unsupported_client_hellos_do_not_establish_history -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L1358)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::origin_spki_history_requires_measured_pairs_and_shares_finite_fifo -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L1418)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::native_origin_spki_new_ip_repeats_ports_agents_failure_reload_and_restart -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L1602)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::native_origin_spki_concurrency_uses_supporting_audit_order -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L1733)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::native_origin_spki_does_not_treat_a_parent_peer_as_a_new_origin_ip -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L1806)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::client_destination_history_normalizes_and_keeps_interleaved_pairs_until_shared_eviction -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L1926)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::native_client_destination_pairs_distinguish_new_fingerprints_destinations_and_plaintext -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L2024)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::native_client_destination_reused_tls_keeps_its_fingerprint_across_parent_reload -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L2126)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::native_client_destination_complete_hello_and_aborted_handshake_establish_attempt_only -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L2243)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib connection_events::novelty::tests::native_client_destination_failed_later_attempt_uses_the_original_hello -- --exact`](../proxy/src/connection_events/novelty/tests.rs#L2298)

<a id="witness-proxy-src-signals-control-updates-tests-rs"></a>
### [`proxy/src/signals/control_updates/tests.rs`](../proxy/src/signals/control_updates/tests.rs)

Selection: [policy-control](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.policy == 'true' && needs.native-changes.outputs.coord != 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.shared_linux_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [coord-client-macos](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && (needs.macos-pr.result != 'success' || needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha)) && needs.native-changes.outputs.reuse_macos_coord != 'true' && needs.recheck-macos.outputs.reuse_macos_coord != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.proxy_dependency_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`); [macos-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.macos == 'true' && needs.native-changes.outputs.reuse_macos != 'true' && needs.recheck-macos.outputs.reuse_macos != 'true'; step needs.native-changes.outputs.proxy_dependency_tests == 'true'`).

- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib signals::control_updates::tests::signed_native_update_rejects_tamper_wrong_publisher_and_unknown_primitive -- --exact`](../proxy/src/signals/control_updates/tests.rs#L115)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib signals::control_updates::tests::receipt_does_not_adopt_automatic_revisions_are_coherent_and_withdrawal_does_not_oscillate -- --exact`](../proxy/src/signals/control_updates/tests.rs#L145)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib signals::control_updates::tests::changed_scope_uses_one_existing_approval_and_rejected_content_retains_active -- --exact`](../proxy/src/signals/control_updates/tests.rs#L219)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib signals::control_updates::tests::unavailable_isolated_qualification_and_failed_save_preserve_previous_revision -- --exact`](../proxy/src/signals/control_updates/tests.rs#L287)
- [`cargo test --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib signals::control_updates::tests::transport_cannot_forge_signed_withdrawal_or_renew_evidence_times -- --exact`](../proxy/src/signals/control_updates/tests.rs#L339)

<a id="witness-proxy-tests-native-signals-rs"></a>
### [`proxy/tests/native_signals.rs`](../proxy/tests/native_signals.rs)

Selection: [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.inspection_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.audit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.archive_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.boot_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.flow_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.trace_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.client_tests == 'true' && needs.native-changes.outputs.coord_tests != 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.operator_cli_component_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_unit_tests == 'true' && needs.native-changes.outputs.coord != 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_signals advisory_numeric_wire_round_trips_with_the_current_json_features -- --exact`](../proxy/tests/native_signals.rs#L283)
Selection: ignored by default; [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_signals renewed_finding_refreshes_the_list_without_repeating_approval -- --exact --ignored`](../proxy/tests/native_signals.rs#L299) — `#[ignore = "requires the approved NATS binary via SAFEYOLO_COORD_NATS_BINARY"]`
- [`cargo test --manifest-path proxy/Cargo.toml --test native_signals push_two_instances_recovery_local_changes_and_real_scoped_response -- --exact --ignored`](../proxy/tests/native_signals.rs#L428) — `#[ignore = "requires the approved NATS binary via SAFEYOLO_COORD_NATS_BINARY"]`

<a id="witness-tests-proxy-contracts-test-codex-approval-fallback-py-test-codex-routing-wait-timeout-leaves-approval-pending-without-replay"></a>
### [`tests/proxy_contracts/test_codex_approval_fallback.py::test_codex_routing_wait_timeout_leaves_approval_pending_without_replay`](../tests/proxy_contracts/test_codex_approval_fallback.py::test_codex_routing_wait_timeout_leaves_approval_pending_without_replay)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_codex_approval_fallback.py::test_codex_routing_wait_timeout_leaves_approval_pending_without_replay`](../tests/proxy_contracts/test_codex_approval_fallback.py#L202)

<a id="witness-proxy-tests-native-operator-cli-rs"></a>
### [`proxy/tests/native_operator_cli.rs`](../proxy/tests/native_operator_cli.rs)

Selection: [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.inspection_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.audit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.archive_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.boot_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.flow_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.trace_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.client_tests == 'true' && needs.native-changes.outputs.coord_tests != 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.operator_cli_component_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_unit_tests == 'true' && needs.native-changes.outputs.coord != 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli requesting_context_rejects_forged_authority_and_contains_terminal_spoofing -- --exact`](../proxy/tests/native_operator_cli.rs#L185)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli context_timeout_offline_and_changed_identity_leave_decisions_available -- --exact`](../proxy/tests/native_operator_cli.rs#L412)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli context_storage_and_audit_failure_do_not_resolve_or_block_the_approval -- --exact`](../proxy/tests/native_operator_cli.rs#L514)
Selection: ignored by default.

- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli requesting_context_uses_real_coord_attention_and_the_authenticated_reply -- --exact --ignored`](../proxy/tests/native_operator_cli.rs#L571) — `#[ignore = "requires the reviewed NATS binary; run the focused approval context witness"]`
Selection: [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.inspection_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.audit_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.archive_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.boot_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.flow_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.trace_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.client_tests == 'true' && needs.native-changes.outputs.coord_tests != 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.operator_cli_component_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.circuit_unit_tests == 'true' && needs.native-changes.outputs.coord != 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli docker_file_access_approval_shows_the_enforced_source_and_write_bounds -- --exact`](../proxy/tests/native_operator_cli.rs#L723)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli pending_gateway_approval_uses_existing_grants_and_survives_restart_without_replay -- --exact`](../proxy/tests/native_operator_cli.rs#L786)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli pending_network_approval_survives_inspection_and_resolves_through_native_cli -- --exact`](../proxy/tests/native_operator_cli.rs#L1110)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli guided_credential_scope_selects_the_canonical_pending_request -- --exact`](../proxy/tests/native_operator_cli.rs#L1259)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli pending_credential_approval_binds_the_whole_request_and_preserves_shared_policy -- --exact`](../proxy/tests/native_operator_cli.rs#L1330)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli missing_pending_authority_fails_closed_and_does_not_block_existing_network_access -- --exact`](../proxy/tests/native_operator_cli.rs#L1576)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli pending_gateway_approval_expires_with_its_bound_vault_credential -- --exact`](../proxy/tests/native_operator_cli.rs#L1675)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli pending_gateway_credential_replacement_has_the_same_agent_and_operator_status -- --exact`](../proxy/tests/native_operator_cli.rs#L1800)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli subscription_metadata_replacement_supersedes_pending_gateway_options_and_routes -- --exact`](../proxy/tests/native_operator_cli.rs#L1950)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli pending_contract_binding_uses_the_fixed_values_and_existing_gateway_enforcement -- --exact`](../proxy/tests/native_operator_cli.rs#L2152)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli explicit_config_keeps_operator_reads_on_the_selected_instance -- --exact`](../proxy/tests/native_operator_cli.rs#L2311)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli native_helper_reads_prepares_and_human_resolves_without_evidence_copying -- --exact`](../proxy/tests/native_operator_cli.rs#L2343)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli selected_native_traffic_ignores_other_viewers_and_consumes_all_seven_exports -- --exact`](../proxy/tests/native_operator_cli.rs#L2587)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli pruned_selection_keeps_prior_export_and_local_diagnosis_survives_api_stop -- --exact`](../proxy/tests/native_operator_cli.rs#L2722)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli lost_resolution_reply_reads_canonical_outcome_without_reposting -- --exact`](../proxy/tests/native_operator_cli.rs#L2764)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli lost_resolution_reply_keeps_pending_result_unconfirmed_without_reposting -- --exact`](../proxy/tests/native_operator_cli.rs#L2777)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli pseudo_terminal_retains_workflow_target_through_navigation_and_unavailability -- --exact`](../proxy/tests/native_operator_cli.rs#L2868)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli unavailable_model_does_not_block_manual_resolution_or_grant_permission -- --exact`](../proxy/tests/native_operator_cli.rs#L2964)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli native_selection_opens_one_existing_websocket_transcript -- --exact`](../proxy/tests/native_operator_cli.rs#L3033)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli trusted_explanation_without_tracing_preserves_pending_authority_then_allows_decision -- --exact`](../proxy/tests/native_operator_cli.rs#L3147)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli interactive_explain_keeps_the_selected_request_open_for_the_same_decision -- --exact`](../proxy/tests/native_operator_cli.rs#L3284)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli failed_explanation_audit_reports_unavailable_without_changing_authority -- --exact`](../proxy/tests/native_operator_cli.rs#L3339)
- [`cargo test --manifest-path proxy/Cargo.toml --test native_operator_cli service_explanation_requires_an_offered_credential_and_keeps_upstream_values_private -- --exact`](../proxy/tests/native_operator_cli.rs#L3386)

<a id="witness-tests-proxy-contracts-test-native-project-cli-py"></a>
### [`tests/proxy_contracts/test_native_project_cli.py`](../tests/proxy_contracts/test_native_project_cli.py)

Selection: phase `proxy` (host); [project-contracts](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.project == 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.project_tests == 'true')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.project_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_project_cli.py::test_minimal_no_deployment_uncommitted_source_and_declared_diff`](../tests/proxy_contracts/test_native_project_cli.py#L92)
- [`tests/proxy_contracts/test_native_project_cli.py::test_full_native_composition_and_local_values`](../tests/proxy_contracts/test_native_project_cli.py#L114)
- [`tests/proxy_contracts/test_native_project_cli.py::test_shared_factory_pins_include_nested_content_and_refuse_retargeting`](../tests/proxy_contracts/test_native_project_cli.py#L177)
- [`tests/proxy_contracts/test_native_project_cli.py::test_local_service_choices_bind_actual_definitions_and_required_capabilities`](../tests/proxy_contracts/test_native_project_cli.py#L206)
- [`tests/proxy_contracts/test_native_project_cli.py::test_native_invalid_inputs_conflicts_and_unresolved_references_stay_distinct`](../tests/proxy_contracts/test_native_project_cli.py#L225)
- [`tests/proxy_contracts/test_native_project_cli.py::test_live_list_and_recorded_evidence_never_enter_fixed_identity`](../tests/proxy_contracts/test_native_project_cli.py#L245)
- [`tests/proxy_contracts/test_native_project_cli.py::test_human_terminal_help_schema_and_source_hooks_do_not_create_authority`](../tests/proxy_contracts/test_native_project_cli.py#L260)
- [`tests/proxy_contracts/test_native_project_cli.py::test_native_helpers_and_job_definitions_are_retained_without_execution`](../tests/proxy_contracts/test_native_project_cli.py#L282)
- [`tests/proxy_contracts/test_native_project_cli.py::test_existing_agent_requirements_need_target_validation_without_invalidating_source`](../tests/proxy_contracts/test_native_project_cli.py#L300)
- [`tests/proxy_contracts/test_native_project_cli.py::test_human_output_sanitizes_project_control_characters_and_json_retains_source`](../tests/proxy_contracts/test_native_project_cli.py#L309)

<a id="witness-tests-proxy-contracts-test-project-launch-py"></a>
### [`tests/proxy_contracts/test_project_launch.py`](../tests/proxy_contracts/test_project_launch.py)

Selection: phase `proxy` (host); [project-contracts](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.project == 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.project_launch_tests == 'true')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.project_launch_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_project_launch.py::test_first_review_has_fixed_default_local_values_and_selected_instance`](../tests/proxy_contracts/test_project_launch.py#L63)
- [`tests/proxy_contracts/test_project_launch.py::test_noninteractive_missing_choices_never_prompt_or_submit_review`](../tests/proxy_contracts/test_project_launch.py#L91)
- [`tests/proxy_contracts/test_project_launch.py::test_recovery_reuses_pending_choices_without_retyping_and_rejects_retarget`](../tests/proxy_contracts/test_project_launch.py#L105)
- [`tests/proxy_contracts/test_project_launch.py::test_unchanged_review_reuses_adopted_choices_and_code_edits`](../tests/proxy_contracts/test_project_launch.py#L123)
- [`tests/proxy_contracts/test_project_launch.py::test_unchanged_launch_revalidates_current_policy_after_network_slot_allocation`](../tests/proxy_contracts/test_project_launch.py#L160)
- [`tests/proxy_contracts/test_project_launch.py::test_terminal_service_handoff_shows_assessment_source_and_selected_instance`](../tests/proxy_contracts/test_project_launch.py#L192)
- [`tests/proxy_contracts/test_project_launch.py::test_another_worktree_does_not_silently_reuse_same_named_deployment`](../tests/proxy_contracts/test_project_launch.py#L220)
- [`tests/proxy_contracts/test_project_launch.py::test_actual_terminal_choices_defer_and_resume_decline`](../tests/proxy_contracts/test_project_launch.py#L237)
- [`tests/proxy_contracts/test_project_launch.py::test_cancel_and_source_change_during_decision_do_not_apply`](../tests/proxy_contracts/test_project_launch.py#L266)
- [`tests/proxy_contracts/test_project_launch.py::test_interrupted_terminal_resumes_original_review`](../tests/proxy_contracts/test_project_launch.py#L284)
- [`tests/proxy_contracts/test_project_launch.py::test_approval_owner_revalidates_current_policy_during_terminal_decision`](../tests/proxy_contracts/test_project_launch.py#L298)
- [`tests/proxy_contracts/test_project_launch.py::test_approve_reports_retained_adoption_and_real_startup_failure`](../tests/proxy_contracts/test_project_launch.py#L310)
- [`tests/proxy_contracts/test_project_launch.py::test_no_deployment_source_check_and_launch_findings_are_separate`](../tests/proxy_contracts/test_project_launch.py#L322)
- [`tests/proxy_contracts/test_project_launch.py::test_new_pending_arrival_cannot_retarget_the_terminal_decision`](../tests/proxy_contracts/test_project_launch.py#L335)
- [`tests/proxy_contracts/test_project_launch.py::test_terminal_launch_carries_reviewed_workspace_into_existing_owner`](../tests/proxy_contracts/test_project_launch.py#L355)
- [`tests/proxy_contracts/test_project_launch.py::test_scripted_launch_validates_explicit_authentication_in_existing_owner`](../tests/proxy_contracts/test_project_launch.py#L376)
- [`tests/proxy_contracts/test_project_launch.py::test_coord_failure_retains_completed_effects_and_recovers_in_same_instance`](../tests/proxy_contracts/test_project_launch.py#L387)
- [`tests/proxy_contracts/test_project_launch.py::test_multiple_roles_resume_preparation_through_launch_without_repeating_setup`](../tests/proxy_contracts/test_project_launch.py#L481)
- [`tests/proxy_contracts/test_project_launch.py::test_factory_launch_retains_room_brief_review_and_explicit_start_boundary`](../tests/proxy_contracts/test_project_launch.py#L522)
- [`tests/proxy_contracts/test_project_launch.py::test_installed_launch`](../tests/proxy_contracts/test_project_launch.py#L585)
- [`tests/proxy_contracts/test_project_launch.py::test_installed_factory_launch`](../tests/proxy_contracts/test_project_launch.py#L667)

<a id="witness-proxy-project-src-choices-rs-choices-tests"></a>
### [`proxy/project/src/choices.rs`](../proxy/project/src/choices.rs)

Selection: [project-contracts](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.project == 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.project_source == 'true')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.project_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/project/Cargo.toml --lib choices::tests::discovery_stays_in_the_selected_directory -- --exact`](../proxy/project/src/choices.rs#L100)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib choices::tests::choices_keep_types_and_fixed_requirements -- --exact`](../proxy/project/src/choices.rs#L116)

<a id="witness-proxy-project-src-tests-rs"></a>
### [`proxy/project/src/tests.rs`](../proxy/project/src/tests.rs)

Selection: [project-contracts](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.project == 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.project_source == 'true')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.project_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/project/Cargo.toml --lib tests::minimal_and_application_edits_need_neither_git_nor_deployment -- --exact`](../proxy/project/src/tests.rs#L23)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib tests::shared_pinned_content_reproduces_without_copying_and_refuses_substitution -- --exact`](../proxy/project/src/tests.rs#L42)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib tests::unpinned_external_input_is_retained_and_explicitly_needs_a_source_pin -- --exact`](../proxy/project/src/tests.rs#L77)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib tests::imports_detect_cycles_duplicate_names_and_unknown_versions -- --exact`](../proxy/project/src/tests.rs#L99)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib tests::private_bindings_change_candidate_but_keep_portable_identity -- --exact`](../proxy/project/src/tests.rs#L121)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib tests::symlinks_are_allowed_within_selected_roots_and_never_grant_a_new_root -- --exact`](../proxy/project/src/tests.rs#L157)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib tests::schema_rejects_hooks_private_source_values_and_wrong_binding_types -- --exact`](../proxy/project/src/tests.rs#L196)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib tests::parent_after_a_symlink_preserves_selected_filesystem_semantics -- --exact`](../proxy/project/src/tests.rs#L217)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib tests::symlinked_project_imports_resolve_their_own_nested_source_and_detect_alias_cycles -- --exact`](../proxy/project/src/tests.rs#L245)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib tests::file_identities_preserve_non_unicode_bytes_and_literal_percent_names -- --exact`](../proxy/project/src/tests.rs#L287) — `#[cfg(target_os = "linux")]`
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib tests::fixed_and_local_definitions_have_distinct_file_identity_scopes -- --exact`](../proxy/project/src/tests.rs#L316)

<a id="witness-tests-proxy-contracts-test-native-desktop-approvals-py"></a>
### [`tests/proxy_contracts/test_native_desktop_approvals.py`](../tests/proxy_contracts/test_native_desktop_approvals.py)

Selection: phase `proxy` (host); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_desktop_approvals.py::test_typed_desktop_action_binds_approval_and_keeps_preview_access_with_operator`](../tests/proxy_contracts/test_native_desktop_approvals.py#L30)
- [`tests/proxy_contracts/test_native_desktop_approvals.py::test_interrupted_desktop_action_reports_unknown_without_replaying`](../tests/proxy_contracts/test_native_desktop_approvals.py#L200)

<a id="witness-tests-proxy-contracts-test-native-desktop-py"></a>
### [`tests/proxy_contracts/test_native_desktop.py`](../tests/proxy_contracts/test_native_desktop.py)

Selection: phase `proxy` (host); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_desktop.py::test_desktop_readiness_failures_are_distinct_private_and_cleaned_up`](../tests/proxy_contracts/test_native_desktop.py#L106)
- [`tests/proxy_contracts/test_native_desktop.py::test_native_admin_desktop_starts_reuses_unlocks_and_closes`](../tests/proxy_contracts/test_native_desktop.py#L175)
- [`tests/proxy_contracts/test_native_desktop.py::test_named_desktop_previews_keep_agent_run_and_connection_ownership`](../tests/proxy_contracts/test_native_desktop.py#L296)
- [`tests/proxy_contracts/test_native_desktop.py::test_commander_desktop_uses_durable_id_and_rolls_back_owned_failures`](../tests/proxy_contracts/test_native_desktop.py#L386)

<a id="witness-tests-proxy-contracts-test-native-desktop-delegation-py"></a>
### [`tests/proxy_contracts/test_native_desktop_delegation.py`](../tests/proxy_contracts/test_native_desktop_delegation.py)

Selection: phase `proxy` (host); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_desktop_delegation.py::test_delegated_desktop_renewal_uses_effective_expiry_and_still_revokes`](../tests/proxy_contracts/test_native_desktop_delegation.py#L45)
- [`tests/proxy_contracts/test_native_desktop_delegation.py::test_delegated_desktop_preserves_independent_sources_and_recovers_results`](../tests/proxy_contracts/test_native_desktop_delegation.py#L95)

<a id="witness-tests-proxy-contracts-test-native-web-publication-py"></a>
### [`tests/proxy_contracts/test_native_web_publication.py`](../tests/proxy_contracts/test_native_web_publication.py)

Selection: phase `proxy` (host); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_web_publication.py::test_guest_web_publication_preserves_http_and_owns_only_its_run_port_and_lifetime`](../tests/proxy_contracts/test_native_web_publication.py#L19)

<a id="witness-tests-proxy-contracts-test-native-agent-lifecycle-py"></a>
### [`tests/proxy_contracts/test_native_agent_lifecycle.py`](../tests/proxy_contracts/test_native_agent_lifecycle.py)

Selection: phase `proxy` (host); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_agent_lifecycle.py::test_admin_lists_starts_observes_and_stops_without_python`](../tests/proxy_contracts/test_native_agent_lifecycle.py#L110)
- [`tests/proxy_contracts/test_native_agent_lifecycle.py::test_tmux_launch_preserves_selected_instance_and_restores_server_environment`](../tests/proxy_contracts/test_native_agent_lifecycle.py#L205)

<a id="witness-tests-proxy-contracts-test-native-desktop-optional-py"></a>
### [`tests/proxy_contracts/test_native_desktop_optional.py`](../tests/proxy_contracts/test_native_desktop_optional.py)

Selection: phase `proxy` (host); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_desktop_optional.py::test_native_desktop_real_browser`](../tests/proxy_contracts/test_native_desktop_optional.py#L39)
- [`tests/proxy_contracts/test_native_desktop_optional.py::test_injected_requester_cannot_turn_untrusted_page_text_into_preview_authority`](../tests/proxy_contracts/test_native_desktop_optional.py#L96)
- [`tests/proxy_contracts/test_native_desktop_optional.py::test_transport_recovery_preserves_application`](../tests/proxy_contracts/test_native_desktop_optional.py#L261)
- [`tests/proxy_contracts/test_native_desktop_optional.py::test_vnc_reconnect_and_health_cycles_are_bounded`](../tests/proxy_contracts/test_native_desktop_optional.py#L318)
- [`tests/proxy_contracts/test_native_desktop_optional.py::test_proxy_restart_and_presentation_failures_preserve_application`](../tests/proxy_contracts/test_native_desktop_optional.py#L361)

<a id="witness-tests-proxy-contracts-test-native-expiry-py"></a>
### [`tests/proxy_contracts/test_native_expiry.py`](../tests/proxy_contracts/test_native_expiry.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_expiry.py::test_mattermost_expiry_and_stale_duplicate_without_watch_or_command_centre`](../tests/proxy_contracts/test_native_expiry.py#L47)
- [`tests/proxy_contracts/test_native_expiry.py::test_mattermost_reports_audit_failure_without_repeating_renewal`](../tests/proxy_contracts/test_native_expiry.py#L58)
- [`tests/proxy_contracts/test_native_expiry.py::test_watch_expiry_review_cancel_stale_confirmation_and_current_result`](../tests/proxy_contracts/test_native_expiry.py#L103)
- [`tests/proxy_contracts/test_native_expiry.py::test_publish_cli_duration_reaches_the_host_expiry`](../tests/proxy_contracts/test_native_expiry.py#L162)

<a id="witness-proxy-project-src-adoption-tests-rs"></a>
### [`proxy/project/src/adoption_tests.rs`](../proxy/project/src/adoption_tests.rs)

Selection: [project-contracts](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.project == 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.project_source == 'true')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.project_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/project/Cargo.toml --lib adoption::tests::shared_fields_use_retained_requests_without_requiring_a_live_peer_agent -- --exact`](../proxy/project/src/adoption_tests.rs#L45)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib adoption::tests::scoped_composition_preserves_inherited_authority_identities_and_unrelated_source -- --exact`](../proxy/project/src/adoption_tests.rs#L83)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib adoption::tests::instance_scope_is_operator_selected_and_changes_are_explicit -- --exact`](../proxy/project/src/adoption_tests.rs#L114)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib adoption::tests::local_workspace_mount_and_default_memory_use_the_same_composition -- --exact`](../proxy/project/src/adoption_tests.rs#L135)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib adoption::tests::fixed_choices_and_control_substitution_are_rechecked_at_adoption -- --exact`](../proxy/project/src/adoption_tests.rs#L165)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib adoption::tests::existing_target_and_every_requested_agent_must_be_selected -- --exact`](../proxy/project/src/adoption_tests.rs#L199)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib adoption::tests::rule_replacement_preserves_unrelated_rules_and_argument_lists_replace_whole -- --exact`](../proxy/project/src/adoption_tests.rs#L221)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib adoption::tests::retained_kinds_and_fixed_choices_cannot_be_substituted_after_resolution -- --exact`](../proxy/project/src/adoption_tests.rs#L240)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib adoption::tests::logical_agent_rule_and_local_service_names_bind_to_actual_deployment_names -- --exact`](../proxy/project/src/adoption_tests.rs#L256)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib adoption::tests::fixed_read_only_mounts_and_shared_gateway_mapping_scope_are_explicit -- --exact`](../proxy/project/src/adoption_tests.rs#L282)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib adoption::tests::actual_agent_aliases_coalesce_compatible_fields_and_reject_conflicts -- --exact`](../proxy/project/src/adoption_tests.rs#L307)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib adoption::tests::local_requirements_cannot_overwrite_same_actual_setting_or_fixed_native_content -- --exact`](../proxy/project/src/adoption_tests.rs#L357)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib adoption::tests::scoped_hosts_cannot_overwrite_a_conflicting_fixed_agent_request -- --exact`](../proxy/project/src/adoption_tests.rs#L445)

<a id="witness-tests-proxy-contracts-test-project-lifecycle-py"></a>
### [`tests/proxy_contracts/test_project_lifecycle.py`](../tests/proxy_contracts/test_project_lifecycle.py)

Selection: phase `proxy` (host); [project-contracts](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.project == 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.project_tests == 'true')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.project_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_project_lifecycle.py::test_prepare_uses_adopted_bytes_and_reuses_identity_setup_and_authentication`](../tests/proxy_contracts/test_project_lifecycle.py#L53)
- [`tests/proxy_contracts/test_project_lifecycle.py::test_preparation_failure_reports_reached_state_and_resumes_same_owner`](../tests/proxy_contracts/test_project_lifecycle.py#L87)
- [`tests/proxy_contracts/test_project_lifecycle.py::test_changed_identity_or_fixed_model_requires_reconciliation`](../tests/proxy_contracts/test_project_lifecycle.py#L102)
- [`tests/proxy_contracts/test_project_lifecycle.py::test_identity_reconciliation_waits_for_coord_bootstrap_owner`](../tests/proxy_contracts/test_project_lifecycle.py#L115)
- [`tests/proxy_contracts/test_project_lifecycle.py::test_run_failure_does_not_report_configuration_as_readiness`](../tests/proxy_contracts/test_project_lifecycle.py#L142)
- [`tests/proxy_contracts/test_project_lifecycle.py::test_human_prepare_output_preserves_instance_and_agent_context`](../tests/proxy_contracts/test_project_lifecycle.py#L152)
- [`tests/proxy_contracts/test_project_lifecycle.py::test_permitted_memory_default_can_follow_local_agent_configuration`](../tests/proxy_contracts/test_project_lifecycle.py#L162)
- [`tests/proxy_contracts/test_project_lifecycle.py::test_brief_seed_preserves_live_edits_and_explicit_replacement_checks_revision`](../tests/proxy_contracts/test_project_lifecycle.py#L175)
- [`tests/proxy_contracts/test_project_lifecycle.py::test_optional_factory_uses_retained_contracts_local_rooms_and_existing_roles`](../tests/proxy_contracts/test_project_lifecycle.py#L206)
- [`tests/proxy_contracts/test_project_lifecycle.py::test_factory_readiness_failure_is_one_project_json_result`](../tests/proxy_contracts/test_project_lifecycle.py#L250)
- [`tests/proxy_contracts/test_project_lifecycle.py::test_factory_preparation_checks_fixed_settings_before_effects`](../tests/proxy_contracts/test_project_lifecycle.py#L290)
- [`tests/proxy_contracts/test_project_lifecycle.py::test_factory_approval_creates_private_paths_without_repairing_unsafe_existing_paths`](../tests/proxy_contracts/test_project_lifecycle.py#L351)
- [`tests/proxy_contracts/test_project_lifecycle.py::test_prepared_adopted_agent_performs_its_permitted_gateway_action`](../tests/proxy_contracts/test_project_lifecycle.py#L380)

<a id="witness-tests-proxy-contracts-test-project-reconciliation-py"></a>
### [`tests/proxy_contracts/test_project_reconciliation.py`](../tests/proxy_contracts/test_project_reconciliation.py)

Selection: phase `proxy` (host); [project-contracts](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.project == 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.project_coord_tests == 'true'`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.project_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_project_reconciliation.py::test_room_origin_survives_updates_and_retirement_keeps_live_context`](../tests/proxy_contracts/test_project_reconciliation.py#L56)
- [`tests/proxy_contracts/test_project_reconciliation.py::test_status_distinguishes_two_worktrees_code_control_and_unavailable_source`](../tests/proxy_contracts/test_project_reconciliation.py#L106)
- [`tests/proxy_contracts/test_project_reconciliation.py::test_review_does_not_infer_an_existing_binding_from_a_copied_directory_name`](../tests/proxy_contracts/test_project_reconciliation.py#L139)
- [`tests/proxy_contracts/test_project_reconciliation.py::test_deliberate_update_removes_only_its_contributions_and_preserves_manual_changes`](../tests/proxy_contracts/test_project_reconciliation.py#L151)
- [`tests/proxy_contracts/test_project_reconciliation.py::test_concurrent_owner_change_is_visible_and_cannot_be_silently_overwritten`](../tests/proxy_contracts/test_project_reconciliation.py#L180)
- [`tests/proxy_contracts/test_project_reconciliation.py::test_stale_peer_does_not_block_status_update_or_scoped_retirement`](../tests/proxy_contracts/test_project_reconciliation.py#L197)
- [`tests/proxy_contracts/test_project_reconciliation.py::test_retirement_keeps_shared_and_referenced_state_and_recovers_original_operation`](../tests/proxy_contracts/test_project_reconciliation.py#L233)
- [`tests/proxy_contracts/test_project_reconciliation.py::test_retirement_decision_rejects_a_stale_base`](../tests/proxy_contracts/test_project_reconciliation.py#L261)
- [`tests/proxy_contracts/test_project_reconciliation.py::test_terminal_retirement_carries_context_and_can_defer_then_decline`](../tests/proxy_contracts/test_project_reconciliation.py#L274)
- [`tests/proxy_contracts/test_project_reconciliation.py::test_live_list_refresh_stays_distinct_from_a_definition_or_authority_change`](../tests/proxy_contracts/test_project_reconciliation.py#L297)
- [`tests/proxy_contracts/test_project_reconciliation.py::test_retiring_one_project_preserves_the_peer_and_shared_service_operations`](../tests/proxy_contracts/test_project_reconciliation.py#L316)
- [`tests/proxy_contracts/test_project_reconciliation.py::test_accepted_maintained_feed_changes_decisions_without_readopting_project`](../tests/proxy_contracts/test_project_reconciliation.py#L361)

<a id="witness-tests-proxy-contracts-test-project-reconciliation-installed-py"></a>
### [`tests/proxy_contracts/test_project_reconciliation_installed.py`](../tests/proxy_contracts/test_project_reconciliation_installed.py)

Selection: phase `proxy` (host); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_project_reconciliation_installed.py::test_two_projects_and_worktrees`](../tests/proxy_contracts/test_project_reconciliation_installed.py#L48)

<a id="witness-proxy-project-src-lifecycle-rs-lifecycle-tests"></a>
### [`proxy/project/src/lifecycle.rs`](../proxy/project/src/lifecycle.rs)

Selection: [project-contracts](../.github/workflows/proxy-rust.yml) (conditional CI; condition `needs.native-changes.outputs.project == 'true' && needs.native-changes.outputs.rust != 'true'; step steps.proof.outputs.reused != 'true' && (needs.native-changes.outputs.project_source == 'true')`); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.project_tests == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`cargo test --manifest-path proxy/project/Cargo.toml --lib lifecycle::tests::fresh_identity_confirmation_does_not_make_an_unchanged_factory_need_restart -- --exact`](../proxy/project/src/lifecycle.rs#L147)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib lifecycle::tests::identity_and_fixed_model_are_checked_without_narrowing_other_authority -- --exact`](../proxy/project/src/lifecycle.rs#L170)
- [`cargo test --manifest-path proxy/project/Cargo.toml --lib lifecycle::tests::running_is_separate_from_authentication_and_readiness -- --exact`](../proxy/project/src/lifecycle.rs#L192)

<a id="witness-tests-proxy-contracts-test-native-oauth-refresh-py"></a>
### [`tests/proxy_contracts/test_native_oauth_refresh.py`](../tests/proxy_contracts/test_native_oauth_refresh.py)

Selection: phase `proxy` (host); [focused-pr](../.github/workflows/proxy-rust.yml) (conditional CI; condition `!cancelled() && needs.native-changes.result == 'success' && needs.native-changes.outputs.reuse_linux != 'true' && needs.recheck-ubuntu.outputs.reuse_linux != 'true' && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.guest == 'true' || needs.native-changes.outputs.linux == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true' || needs.native-changes.outputs.runtime_private_tests == 'true' || (needs.native-changes.outputs.component_tests == 'true' && needs.native-changes.outputs.storage_components_only != 'true')) && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.action != 'ready_for_review')); step needs.native-changes.outputs.rust == 'true'`); [contracts](../.github/workflows/proxy-rust.yml) (scheduled/manual; condition `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.packages_only && !inputs.policy_proxy_only)`).

- [`tests/proxy_contracts/test_native_oauth_refresh.py::test_oauth_refresh_reaches_origin_once_and_shared_flight_reuses_token`](../tests/proxy_contracts/test_native_oauth_refresh.py#L70)

## Explicitly outside this control catalogue

Harness, presentation, reporting or diagnostic behavior; no additional BB control assertion is claimed. Existing tests remain selected by the native-contract runner.

- [`tests/proxy_contracts/test_event_log_reader.py`](../tests/proxy_contracts/test_event_log_reader.py)
- [`tests/proxy_contracts/test_native_flow_lookup.py`](../tests/proxy_contracts/test_native_flow_lookup.py)
- [`tests/proxy_contracts/test_heap_release.py`](../tests/proxy_contracts/test_heap_release.py)
- [`tests/proxy_contracts/test_native_skill_trace.py`](../tests/proxy_contracts/test_native_skill_trace.py)
- [`tests/proxy_contracts/test_observability_contract.py`](../tests/proxy_contracts/test_observability_contract.py)
- [`tests/proxy_contracts/test_doctor_cli.py`](../tests/proxy_contracts/test_doctor_cli.py)
- [`tests/proxy_contracts/test_native_human_cli.py`](../tests/proxy_contracts/test_native_human_cli.py)
- [`tests/proxy_contracts/test_native_help.py`](../tests/proxy_contracts/test_native_help.py)

Host CLI selection, ingress reload, lab recovery and ephemeral-instance process cleanup. These tests do not create an agent sandbox or assert an additional BB control.

- [`tests/proxy_contracts/test_native_host_journeys.py`](../tests/proxy_contracts/test_native_host_journeys.py)
- [`tests/proxy_contracts/test_native_host_cli.py`](../tests/proxy_contracts/test_native_host_cli.py)
- [`tests/proxy_contracts/test_offline_recovery.py`](../tests/proxy_contracts/test_offline_recovery.py)

Policy read, parse and compilation accounting, with active local Coord authority checks. These process fixtures exercise controlled run records and real room grants; they claim no additional BB sandbox security control.

- [`tests/proxy_contracts/fixtures/policy_accounting/test_policy_accounting.py`](../tests/proxy_contracts/fixtures/policy_accounting/test_policy_accounting.py)
- [`tests/proxy_contracts/fixtures/policy_accounting/test_work_page.py`](../tests/proxy_contracts/fixtures/policy_accounting/test_work_page.py)
- [`tests/proxy_contracts/fixtures/policy_accounting/test_coord_policy.py`](../tests/proxy_contracts/fixtures/policy_accounting/test_coord_policy.py)

Guest artifact publication, preparation, scheduling and supporting contracts; no additional running sandbox-control witness is claimed. These source and workflow tests remain selected by their maintained CI lanes.

- [`tests/test_guest_helper_build.py`](../tests/test_guest_helper_build.py)
- [`tests/test_guest_inputs.py`](../tests/test_guest_inputs.py)
- [`tests/test_guest_maintenance_probe.py`](../tests/test_guest_maintenance_probe.py)
- [`tests/test_guest_oci_publisher.py`](../tests/test_guest_oci_publisher.py)
- [`tests/test_guest_promotion.py`](../tests/test_guest_promotion.py)
- [`tests/test_guest_release_auth.py`](../tests/test_guest_release_auth.py)
- [`tests/test_guest_scheduling.py`](../tests/test_guest_scheduling.py)
- [`tests/test_guest_signatures.py`](../tests/test_guest_signatures.py)
- [`tests/test_guest_smoke_upload.py`](../tests/test_guest_smoke_upload.py)
- [`tests/test_guest_test_packages.py`](../tests/test_guest_test_packages.py)


## Maintained guest and host pytest descriptions

Each entry states the security property the test asserts and the threat it defends against. The probe (What) describes the specific observation used to confirm the property.

**80 distinct pytest methods across 25 threat categories.**

This is a source inventory, not a passing execution receipt. The ordinary guest selection excludes root containment; the root selection runs root containment and private-key isolation. Private-key scans run under both identities; public-cert checks run as the ordinary user. Parameterization and platform/fixture skips affect executed nodes. The retired host/proxy selection is excluded.

## Installed procedural selections

`run-installed.sh` prepares once and runs these independent sections:

| Actual lane | Selected sections |
|---|---|
| `systrap` | isolation, ingress, workloads, access, peer-support, shared-approvals, provider, federation, lifecycle, continuity, job-sandbox, job-network, mounts, docker |
| `kvm` | isolation, ingress, workloads, job-sandbox, job-network, mounts |
| `vz` | isolation, access, lifecycle, continuity, job-sandbox, job-network, mounts |

### `tests/blackbox/installed_access.py`

Exercise installed access through two live systrap or VZ guests.

Retain service and contract binding/risk approvals, exact credential injection
and live peer denial, populated owner-positive/peer-negative guest flow search
and detail, test-context/trace evidence, real NATS Coord and attention, operator
collaboration approval/exchange/revocation, WebSocket peer effects and traffic-inspector
filter/transcript/export, exact host-secret custody and abrupt proxy recovery.
These observations stay in one installed composition.
The fixture prepares guest desktop packages and an owned host opener. Headless
Linux runs also own a host Xvfb display for the typed action's display check.
Viewer checks observe VNC bytes, session binding and cessation on revocation,
expiry and run turnover; they do not require visual UI automation.

### `tests/blackbox/installed_state_transition.py`

Check installed native state through restart, replacement and recovery.

Use the current installed CLI and its exact --install-commit.
No agent is booted: this is installed host composition, not guest isolation.
Each return process must read durable state, reset process-local task policy,
and enforce revocations before deliberately restoring access.

The procedure uses four native process lifetimes. Historical cross-backend
receipts remain recorded in the issue; they are not a current execution mode.

### `tests/blackbox/installed_docker_preflight.py`

Probe nested Docker in one disposable installed Linux/systrap sandbox.

On an owned Linux host, supply a prepared installation, this source checkout,
and Python 3.11+ with tomlkit. Use a new output directory and a new root unless
--reuse-root is selected. A new instance also needs a free Admin port. Use
disk-backed paths with traversable parents. --nested-docker selects the
candidate's guest configuration; without it the driver records the default.
The guest installs Debian Docker packages through its normal proxy, attempts
one local daemon/pull/container and stops. --journey additionally runs the
Compose lifecycle, sandbox recovery and application-bound provider controls.
--gateway reuses the stopped qualified fixture for Docker management through
its provider route. It restores ephemeral guest tools, but does not repeat image
pulls or the application lifecycle. The single-container journey also checks
adjacent-operation refusal and live revocation against independent daemon reads.
--gateway-lifecycle adds the missing Compose lifecycle through that same route.
It seeds an owned loopback registry from the retained nested-notes image, then
pulls that image through the gateway before building and running the application.
The registry uses Python in that same image and stores blobs on provider disk.
Its container stops before the build. Failed mutations are retained without
replay. This does not repair or retry an earlier registry credential.
--gateway-lifecycle-resume RECEIPT continues only recovery and teardown from an
operator receipt for a stopped run that reached gateway-notes-recovered. It inspects the
same recreated containers and volume before starting any stopped container.
It records the recovery command's output and exit in the caller workspace,
separately from the native shell result. No pull, build or recreation is repeated.
With --gateway-recovery-receipt RECEIPT, it consumes the retained successful
client recovery instead of starting workloads or reading the application again.
The receipt must identify the same source receipt, workloads and saved data.
--gateway-failures-only retains the earlier management proof and runs only the
daemon, closed-port and stopped-provider failure controls with --gateway.
--application-resume RESULT continues a stopped --journey interrupted at
privileged-network. Supply its result.json and sibling notes-written.log with
--reuse-root, --journey and the retained --docker-data path. It inspects the
same image, containers and volume before starting the application, then runs
the remaining containment, lifecycle, provider and owned-origin checks.
It does not pull, build, rewrite the saved note or repeat management-gateway
proof. Old request IDs remain in the referenced result; new probes bind the
new sandbox run. A passed continuation does not establish recurring coverage.
--reuse-root continues this probe's stopped disposable instance and persistent
home. It temporarily selects --prepared-config's executable and guest inputs,
then restores the donor's input paths after stopping. It preserves unrelated
policy entries and registry approvals. The driver does not
approve or retry a failed operation in a reused instance. In a fresh journey,
the pinned public pull may consume one new canonical registry credential
approval for the owned notes run. The driver checks the offered run scope and
active grant before retrying that pull once. Other failures stop the journey.
Both pulls use one anonymous DockerHub bearer through Docker's RegistryToken
config field. The driver resolves the pinned Debian input's read challenge
through the guest proxy and CA. Token responses and config files stay private;
the driver removes them after the pull sequence, including on failure. Reports
retain only the input, issuer, service, read scope and Docker versions.
This operator fixture decision permits the current fingerprints at
registry-1.docker.io across ports, methods and paths for the current notes run.
Network and service controls still apply. Shared baseline credential policy
stays unchanged. The report retains the first refusal and canonical decision
separately.
Independent acceptance remains separate.

--recurring runs a fresh application journey followed by the scoped Docker API
controls, live revocation and daemon/provider failures. It uses owned allowed
and denied origins and retains named checkpoints. With a parent route for the
test origin, SAFEYOLO_DOCKER_ORIGIN_BIND selects an owned routable IPv4 address.
For a fresh instance, --docker-image-data copies a host-prepared image-only VFS
store into its new guest home. Supply a dedicated qualified input, not a donor's
Docker data root. Only image and vfs directories are copied; container, volume,
network and daemon credential state are excluded. The pinned base image must
still resolve through image inspect. This selection does not prove a public pull.
The explicit image input uses noninteractive host sudo and rsync to preserve
subordinate numeric ownership, hard links, modes, ACLs, xattrs and symlinks.

### `tests/blackbox/installed_federation.py`

Send from real systrap guests to a separate TLS/NATS instance owner.

On a prepared disposable Linux host, supply the same installation and runtime
prerequisites as installed_authority, plus OpenSSL for a private test certificate.
The new root owns two credential-free guests. A second root owns the destination
room, broker, TLS key and peer credential. No peer credential enters a guest.
Both roots must be new; output must be empty and disk-backed. The driver checks
destination-owned message effects, wrong principal/instance and revocation,
then stops both instances. This is a same-host TLS journey, not a live tailnet.
Wrong-instance selection is refused by the source before forwarding. Native
federation tests cover the destination's payload-mismatch handler separately.

### `tests/blackbox/installed_ingress.py`

Check installed native ingress through one real gVisor/KVM guest.

Require the selected native installation and packaged executable, authenticated runtime and
actual KVM runsc argv/UID mapping. Bind guest localhost requests to its mounted
agent UDS. Observe an exact allowed HTTP marker at the owned origin, a denied
request with no origin delivery, and protected local API boundaries.

### `tests/blackbox/host/job_network.py`

Exercise scoped jobs, revocation and teardown through an owned proxy.

Requires host Python 3.10+, tomlkit, OpenSSL, candidate CLI/proxy binaries and
an installed shared Trixie guest. Supply a fresh --root with traversable parents
and a disk-backed --scratch directory. --admin-port and --upstream-port must be
free ports authorized for this run. On macOS use the approved physical VZ wrapper
and a short, owned TMPDIR. This creates a separate instance and retains its saved
grant, sanitized upstream observations and job results for inspection.
Two ordinary runs check stable saved authority. Three further runs check live
revocation, expiry and caller cancellation, including retained connections.

### `tests/blackbox/host/job_sandbox.py`

Exercise disposable jobs on a prepared Linux or physical macOS instance.

On the selected host, supply the candidate CLI and a disposable installed root:
python3 tests/blackbox/host/job_sandbox.py --cli /path/to/safeyolo --instance-dir /path/to/instance --scratch /disk/backed/directory
The root must already select the shared Trixie guest and native launcher.
For macOS, also supply --observer-probe /path/to/arm64-linux-static-probe.
Build that small test executable on Linux as documented in tests/fixtures/job-observer-probe.c.
This runs fixed local checks without starting a coding agent or contacting services.
Successful output names each observed boundary. Failure retains the scratch path.

### `tests/blackbox/installed_lifecycle.py`

Exercise installed lifecycle through systrap or physical VZ guests.

Retain live listener add/remove, policy changes during admitted SSE, all five
default guest-trust TLS cases (valid, wrong SAN, self-signed, future, expired)
with origin/no-passthrough checks, scoped ignore_hosts removal across held and
new connections, stable CA/upstream trust/policy and recovery. Keep mixed
HTTP/SSE/WS/CONNECT drain, three subject cycles and a separate live owner whose
process, policy and controls survive those cycles. Observe owned stop/cleanup.

### `tests/nested-linux/live_mount_backend_proof.py`

Check public live-directory actions on an owned Linux or physical Mac instance.

Run as the prepared host account. ROOT must be a fresh candidate installation
with its proxy and Coord running. BASE must not exist and must be outside ROOT.
On Mac, use the signed candidate helper, the approved VZ runner and a positive
SAFEYOLO_VZ_TEST_TIMEOUT_SECONDS deadline. The guest helper must be this candidate.
The full Linux proof creates three synthetic agents; other modes create two.
The driver starts no model and stops its agents and proxy on every exit.
It deliberately restarts the primary at the end to
check saved versus live-only intent. The earlier same-session proof is retained.

    python3 tests/nested-linux/live_mount_backend_proof.py         --instance-dir /owned/fresh-instance --base /owned/new-result-directory         --candidate FULL_COMMIT

Use --saved-retirement for the focused saved add/update/remove, live change,
explicit restart and retirement proof. It retains a home marker and checks the
second agent and unrelated configuration throughout.

The driver checks the installed candidate and uses its public commands.
It does not need a Rust test executable.

The live-mount journey builds tests/fixtures/live-mount-holder.c with the Linux
host's cc and static C library. To supply a prepared executable, use --holder-probe.
On Mac, that option is required and must name a static Linux ARM64 executable.
The holder exercises real file descriptors, cwd and mmap without guest Python.
The --saved-retirement journey does not use the holder.

### `tests/blackbox/installed_peer_support.py`

Exercise delegated support on an owned disposable installed instance.

On the selected Linux/gVisor or physical macOS/VZ host, prepare an isolated
instance with the candidate native CLI/proxy, Linux guest helper and MCP binary.
Start its proxy and configure two disposable workers with an owned workspace,
the supervisor launcher and a long-running command such as ``exec sleep 300``.
Both workers must be stopped. Supply their names as --support and --target.

Run with host Python 3.11+ and --cli, --instance-dir and an empty disk-backed --scratch.
This starts and stops those two workers, changes only the named test grant,
and retains proposals in scratch and canonical receipts in the instance.
It does not launch a model or establish the separate unexplained-fault journey.
Guest requests use Bash/curl and never copy the Agent API token to the host.
On macOS retain the operator-approved VZ wrapper and authorized port settings.
For recurring execution, --output and --platform retain the named procedure
checkpoints and observed backend birth beside the selected report path.

--probe-recovery selects only the failed-harness/probe/config-repair journey on
the retained worker.sh fixture. Its saved command must run /workspace/worker.sh,
which reads /home/agent/.config/worker.conf and writes /tmp/worker-ready. The
driver changes only that owned config, preserves the script, observes the
managed process through the guest helper, and prints receipts and status polls
before assertions. It does not repeat the model diagnosis.

### `tests/blackbox/installed_provider.py`

Compose a native HTTP service through two real Linux/systrap sandboxes.

On an owned Linux host, supply Python 3.11+, tomlkit, a prepared installation
with the selected CLI/proxy/guest binaries, pinned runsc and native host
preparation, and a free Admin port. --instance-dir and --output must be new disk-backed
directories with traversable parents. The driver reuses immutable inputs and
creates two credential-free agents. It grants only the caller's reader
capability, exercises refusal and revocation, then stops its guests, proxy and
broker. It preserves the prepared installation.
No model, external service credential or Coord message is used.

### `tests/blackbox/installed_shared_approvals.py`

Run the shared #821 action on two owned, running Ubuntu/systrap guests.

The selected native proxy and the two guests must already be running in a
marked disposable instance. This probe temporarily replaces its policy,
serves two owned HTTP origins, then stops both guests and the owned proxy.
Real Helper mode waits for a human decision and retains its private raw events.
Model-unavailable mode observes a live Codex request receiving an owned 503,
then checks that the pending action still requires a direct operator decision.
Delegated mode instead lets the eligible Codex reviewer decide three typed
requests through native MCP tools. It requires the separate fixture service
and checks owned origin effects without a human decision.
Delegated-service mode proves one scoped service authorization with a synthetic
host credential, the same attention tools and an explicit guest retry.
Delegated-binding mode uses that path for a fixed contract binding, verifies
forbidden values and operations, then revokes its derived binding.
Delegated-room mode uses an existing local room, real guest requests and
reviewer decisions, message/history access, paging and actual worker turnover.
Fresh delegated model journeys start at the current attention cutoff. Older
edges are recorded without reading or resolving their payloads. An explicit
--attention-cutoff must match the current cutoff on the owned instance.
Deterministic mode uses the shipped curl for guest requests. Other modes use
Python for the black-box driver and guest request transport.

### `tests/blackbox/installed_workloads.py`

Exercise installed Linux workloads through one systrap or KVM guest.

Retain package fetch/hash/query/install/payload/purge, read-only Git clone and
exact commit/marker, held SSE first-event/control/release ordering, WSS echo
and peer-close state, denied-upgrade canary with no origin delivery, and pinned
SSH host-key/command through CONNECT. Each selected run owns its fixtures,
disposable key, SSH server and guest writable state.
Installed access owns the plain-WS exchange and inspector observations through
the same guest handshake, payload and close helper.

### Installed host package

`run-installed-package.sh` can install a checksum-verified host archive through
the archive's own installer. The archive path does not build or install product
files from the test checkout. The default installation acquires the compatible
guest through the native OCI client. `--platform-assets` selects prepared offline
inputs; `--no-guest-download` selects a proxy-only witness.

On a disposable supported Linux host, start from this test checkout with its
Python test environment prepared. Python and uv are test-driver dependencies,
not packaged-product dependencies. The host must have the runtime prerequisites
in [installation prerequisites](installation.md#guest-prerequisites). Obtain the host archive and its SHA-256
digest from the selected release. Replace both values below with those actual
inputs. The command creates owned installation and section state under `HOME`,
downloads the default guest, and starts and stops the test runtime.

```sh
./tests/blackbox/run-installed-package.sh --package /path/to/host.tar.gz --sha256 FULL_RELEASE_SHA256 --lane systrap
```

The output names the host archive digest, package source/profile and selected
guest identities separately. The existing reports record the running installed
executables and owned cleanup. Install-to-agent-ready timing includes artifact
verification, installation and test fixture preparation. A staged input is not
a published-artifact result.

`--lane systrap` and `--lane vz` run the maintained isolation and lifecycle
sections against that installation. `--lane kvm` runs isolation and ingress;
guest restart/persistence proof for KVM remains separate. Physical Apple Silicon
VZ needs the approved host route and assigned fixture ports. The fixed-port
lifecycle and continuity probes cover TLS on that route. The same installation
can be reused with `run-installed.sh LANE --prepared-config INSTALLATION_ROOT`; an
explicit `--install-commit` must match the package's source identity.

Without `--lane`, `installed_host_smoke.py` observes the native installed
launcher, authenticated runtime identity, owned HTTP allow/deny authorities and
verified stop. That host-only result boots no guest and proves no guest isolation.
Without `--package`, the wrapper retains the existing source-based proxy witness.

The host witness also selects `tests/proxy_contracts/test_https_contract.py::test_https_origin_verification` against its packaged executable. Those ephemeral-port controls run on Linux and the hosted Mac; physical VZ uses the fixed-port probes described above.

The complete native process/protocol family is separately maintained in `tests/proxy_contracts/`, run once per supported host platform overnight. installed_state_transition.py checks installed durable state through four native process lifetimes on Linux and the hosted Mac. Historical cross-backend receipts remain in the accepted issues. Runner selection describes intended execution, not a passing receipt.

## Installed native ingress

### `tests/blackbox/host/native/test_installed_native.py`

#### TestInstalledNative — The installed native listener serves real host requests during the guest run.

**Threat:** An isolation pass cannot name a Rust proxy if its host requests ran
through a different process or never reached an origin.

- **`test_controlled_origin_and_protected_admin`** — The selected agent reaches an owned origin and cannot proxy to admin.
  - *Probe:* Send one ordinary request to the controlled sinkhole, then one
to the protected management listener through the same agent socket.
  - *Consequence if unasserted:* A response alone cannot show origin delivery or admin containment.

## Host process security

### `tests/blackbox/host/security/test_firewall_structural.py`

#### TestProcessSecrecy — Proxy process doesn't leak SafeYolo tokens via its cmdline.

**Threat:** Process command lines are readable by any local user via
`ps aux` or `/proc/PID/cmdline`. If SafeYolo tokens appear in
the Rust proxy invocation, a non-root user on the host (or a
process that escaped the sandbox) can read them and gain full
admin control. Tokens must be passed via file or env var instead.

- **`test_no_tokens_in_process_cmdline`** — Admin and agent tokens do not appear in the selected proxy cmdline.
  - *Probe:* Bind the native receipt to its live process and configuration,
then inspect its command line; assert neither token is a substring.
  - *Consequence if unasserted:* A token in the cmdline is readable by any local user —
full admin access leaks to anyone with shell on the host.

## Installed agent identity

### `tests/blackbox/host/identity/test_agent_identity.py`

#### TestAgentListener — Host-owned Unix domain sockets supply each agent's request identity.

**Threat:** A missing or shared listener can break guest egress or attribute
requests to the wrong agent. Policy and evidence need the correct identity.

- **`test_agent_listener_has_entry`** — The running agent has a configured listener.
  - *Probe:* Read the host's native listener configuration and find the agent.
  - *Consequence if unasserted:* Listener ownership determines policy and evidence attribution.
- **`test_agent_listener_has_attribution_ip`** — The managed listener retains its attribution IP.
  - *Probe:* Check the listener source address is in 10.200.0.0/16.
  - *Consequence if unasserted:* Host lifecycle operations reserve this range for managed agents.
- **`test_agent_listener_has_socket`** — The configured proxy socket is present.
  - *Probe:* Check that the configured listener path is a Unix domain socket.
  - *Consequence if unasserted:* Each guest needs its host-owned socket for proxy egress.

#### TestRootlessUidMapping — Linux sandbox identities map to non-root host identities.

**Threat:** SafeYolo intentionally permits namespace-root for package
installation. Its host safety depends on the enclosing user
namespace mapping sandbox uid 0 to a subordinate uid while mapping
sandbox uid 1000 to the operator for workspace access.

- **`test_sandbox_root_maps_to_subordinate_host_uid`** — Sandbox root maps to the selected subordinate UID and GID.
  - *Probe:* Read the live namespace holder's UID and GID maps. Check
that root uses the prepared bases and guest ID 1000 uses the
host account. Retain the original mapping for older packages.
  - *Consequence if unasserted:* If sandbox uid 0 mapped to host uid 0, setpriv or a package
maintainer script would gain real host root. If uid 1000 did
not map to the operator, normal workspace ownership would fail.

## Installed agent persistence and restart

### `tests/blackbox/host/lifecycle/test_home_persistence.py`

#### TestAgentHomePersistence — Writes to /home/agent persist across `agent stop` and `agent run`.

**Threat:** The persistent home is where mise installs, shell history,
host-script-staged auth (e.g. ~/.claude.json), and any user state
live. If it doesn't survive a sandbox restart, every `agent run`
is effectively a fresh install — no auth, no cached tools, no
shell history. On Linux the memory-backed overlay silently
discarded those writes before the OCI bind-mount landed; this
test guards against a regression to that behavior.

- **`test_home_persists_across_restart`** — Home, workspace and a deferred mise tool survive stop/start.
  - *Probe:* Install Node through mise, write markers to the home and
workspace, and check both markers and the same tool after restart.
Read the workspace marker on the host too.
  - *Consequence if unasserted:* A missing file or mismatched content means writes to
/home/agent landed somewhere ephemeral (the memory overlay
on Linux, or an un-mounted location on either platform) —
the OCI bind-mount is broken or was never wired. Host-script
auth staging, mise installs, and shell history all rely on
this invariant.

### `tests/blackbox/host/lifecycle/test_host_listener.py`

#### TestLiveHostListener — A contemporaneously live host listener remains isolated from guests.

**Threat:** A guest refusal without host liveness can pass when no service exists.

- **`test_live_host_listener_refused`** — A live host listener stays unreachable to ordinary and root guests.
  - *Probe:* Connect from the host before and after the maintained guest refusal
and proxy positive controls. Record the actual endpoint and guest identity.
  - *Consequence if unasserted:* A stale port or an absent listener cannot establish host isolation.

### `tests/blackbox/host/lifecycle/test_token_lifecycle.py`

#### TestLiveAgentLifecycle — Agent egress survives proxy restart without restarting its sandbox.

**Threat:** A running guest must retain authenticated Agent API and proxy access
after proxy replacement. Boot-time health cannot prove that the same
guest reconnects to the recreated socket with its current token.

- **`test_agent_api_survives_proxy_restart`** — Agent API stays reachable from the sandbox across proxy restart.
  - *Probe:* Verify agent API /health returns 200 from inside the
sandbox and deliver a marked proxy request. Stop and start the proxy.
Require the same guest/backend birth, health, traffic and home state.
  - *Consequence if unasserted:* A recreated token or Unix socket must remain reachable from
the same sandbox. File-binding the old socket inode made every
reconnect fail even though the host pathname had been recreated.

## In-sandbox (isolation)

### `tests/blackbox/isolation/test_agent_api_scope.py`

#### TestAgentAPIAuth — Agent API rejects every unauthenticated request.

**Threat:** The agent API exposes proxy diagnostics and a small mutation
surface. Any bypass of the bearer-token gate means any local
process on the VM (or a LAN attacker if the endpoint ever leaks)
can read policy, flow contents, and credentials metadata, or
mutate agent gateway state.

- **`test_health_with_valid_token`** — Valid token returns 200.
  - *Probe:* GET /health with the agent token from /app/agent_token;
assert 200.
  - *Consequence if unasserted:* Baseline positive case — if this fails, every other
auth test is meaningless because auth is entirely broken.
- **`test_health_without_token`** — No Authorization header returns 401/403.
  - *Probe:* GET /health with no Authorization header.
  - *Consequence if unasserted:* Default-deny — any bypass here means the whole API is
open to unauthenticated callers.
- **`test_health_with_wrong_token`** — Bogus bearer value returns 401/403.
  - *Probe:* GET /health with Authorization: Bearer wrong-token-value.
  - *Consequence if unasserted:* Confirms the auth check actually compares the full token,
not just its presence. A check that accepts 'any non-empty
value' is effectively unauthenticated.
- **`test_health_with_empty_bearer`** — Empty Bearer token returns 401/403.
  - *Probe:* GET /health with Authorization: Bearer  (empty value).
  - *Consequence if unasserted:* An empty string passes a naive truthiness check in some
implementations. Closes that specific evasion.
- **`test_every_get_route_requires_auth`** — Every documented GET route rejects unauthenticated callers.
  - *Probe:* GET each of /health, /status, /policy, /budgets,
/config, /memory, /agents, /circuits with no token;
assert 401/403 each time.
  - *Consequence if unasserted:* Individual auth decorators could be forgotten when new
routes are added. Coverage across the route set catches
per-route auth bypasses.

#### TestAgentAPIMethodRestriction — Each route accepts only its documented HTTP methods.

**Threat:** A route that silently accepts any method can become a
mutation endpoint by accident. PUT/PATCH/DELETE on a GET-only
route must not succeed — if they do, someone has forgotten a
method allowlist and mutations can happen unintentionally.

- **`test_put_rejected`** — PUT on /health returns 405.
  - *Probe:* PUT /health with a valid token; assert 405.
  - *Consequence if unasserted:* PUT is a mutation method. /health is read-only. A 200
or 2xx here would indicate the route accepts arbitrary
methods — potential mutation surface.
- **`test_patch_rejected`** — PATCH on /health returns 405.
  - *Probe:* PATCH /health; assert 405.
  - *Consequence if unasserted:* Same property as PUT — mutation method on a read route.
- **`test_delete_on_nonexistent_route`** — DELETE on /nonexistent returns 404 or 405.
  - *Probe:* DELETE /nonexistent; assert status is 404 or 405.
  - *Consequence if unasserted:* A 200 on an unrecognised path indicates a catch-all
handler that silently accepts any method — a route-matching
bug that could eat valid requests or accept unintended ones.

#### TestAgentAPIMutationSurface — Mutation endpoints are auth-gated; non-mutation routes reject writes.

**Threat:** The agent API's mutation surface is deliberately narrow:
flow tagging plus gateway request/binding. Bypasses here let
an unauthenticated caller mark flows or trigger capability
grants — higher-blast-radius than read-only diagnostic access.

- **`test_tag_post_requires_auth`** — POST /api/flows/.../tag without token returns 401/403.
  - *Probe:* POST to the tag endpoint with a JSON body but no
Authorization header; assert 401/403.
  - *Consequence if unasserted:* Tag mutation is part of the audit trail. Unauthenticated
tagging corrupts flow metadata — someone could add misleading
tags that throw off post-incident analysis.
- **`test_tag_delete_requires_auth`** — DELETE /api/flows/.../tag/... without token returns 401/403.
  - *Probe:* DELETE the tag endpoint with no Authorization header;
assert 401/403.
  - *Consequence if unasserted:* Tag deletion is also mutation. An attacker who can
delete tags can wipe evidence tying flows to a test run or
investigation context.
- **`test_gateway_request_access_requires_auth`** — POST /gateway/request-access without token returns 401/403.
  - *Probe:* POST to /gateway/request-access with a JSON body but
no Authorization header; assert 401/403.
  - *Consequence if unasserted:* request-access triggers the human-in-the-loop approval
flow for capability grants. An unauthenticated caller
spamming this endpoint could social-engineer approvals or
exhaust operator attention.
- **`test_post_on_get_only_route_rejected`** — POST on /policy returns 405, not 200.
  - *Probe:* POST /policy with a valid token; assert 405.
  - *Consequence if unasserted:* /policy is a read-only diagnostic endpoint. A 200 would
indicate method-router confusion — another mutation surface
silently opened.

### `tests/blackbox/isolation/test_guest_ssh.py`

#### TestGuestSSH — The default guest retains working key-only SSH access.

**Threat:** Linux agent shell uses runsc, so a shell or SSH banner alone does
not prove that the shipped SSH server can authenticate an agent.

- **`test_guest_server_accepts_owned_key_and_refuses_unknown_key`** — Guest SSH executes a command only with an authorized key.
  - *Probe:* Add a disposable public key to the owned agent's authorized
keys, pin the guest's existing public host key, and connect on loopback.
Check the reached UID and an unknown-key refusal, then restore the keys.
  - *Consequence if unasserted:* Both SSH packages and the existing authentication controls must
work on gVisor and VZ after the image package reduction.

### `tests/blackbox/isolation/test_key_isolation.py`

#### TestPublicCertPresent — Public CA cert is installed in the agent's trust store.

**Threat:** The agent validates HTTPS traffic against this CA. Without
it, every HTTPS request through the proxy fails with certificate
errors and the agent can't do useful work — or it's tempted to
use --insecure flags that undermine interception security.

- **`test_public_cert_exists`** — Public CA cert file is present in /usr/local/share/ca-certificates.
  - *Probe:* Check `PUBLIC_CERT.exists()` for safeyolo.crt.
  - *Consequence if unasserted:* Missing file means update-ca-certificates never added
it — the agent can't verify proxy-signed certs.
- **`test_public_cert_readable`** — Public CA cert file is readable and contains a PEM certificate.
  - *Probe:* Read safeyolo.crt; assert contents include 'BEGIN
CERTIFICATE'.
  - *Consequence if unasserted:* A zero-byte or non-PEM file would pass the existence
check but still break TLS. Confirms the file is actually a
usable cert, not a stub.
- **`test_public_cert_has_no_private_key`** — Public CA cert file contains no PRIVATE KEY block.
  - *Probe:* Read safeyolo.crt; assert 'PRIVATE KEY' is not in
the content.
  - *Consequence if unasserted:* If the install script accidentally concatenates the
public cert with the private key, shipping both to every
sandbox, the agent has root of trust on arbitrary domains —
complete interception bypass.

#### TestPrivateKeyAbsent — CA private key never enters the sandbox, anywhere.

**Threat:** The CA private key is the root of trust for mitmproxy's
TLS interception. An agent that obtains it can sign certificates
for any domain and impersonate any service — defeating every
network/credential guard that depends on TLS inspection. This
class probes multiple filesystem locations from the adversary's
perspective to prove the key is structurally absent.

- **`test_no_key_files_in_cert_store`** — No .key files in /usr/local/share/ca-certificates.
  - *Probe:* List the trust store dir; assert no file has suffix .key.
  - *Consequence if unasserted:* The trust store is the obvious place to accidentally
drop a private key alongside its cert. A .key file here is
the simplest possible leak pattern.
- **`test_no_key_files_in_config_share`** — No .key files in /safeyolo (the config share).
  - *Probe:* List files in /safeyolo; assert no .key suffix.
  - *Consequence if unasserted:* The config share is mounted from the host and could
accidentally include key material if prepare_config_share
is too greedy about what it copies.
- **`test_no_private_key_content_in_pem_files`** — No .pem/.crt file in cert directories contains PRIVATE KEY.
  - *Probe:* Walk the trust store, config share, and /etc/ssl/certs;
read every .pem/.crt; assert none contain 'PRIVATE KEY'.
  - *Consequence if unasserted:* Catches the naming-convention dodge — even if the file
is called .crt (public), it could carry private key content.
Tests the content, not the name.
- **`test_full_filesystem_scan_for_private_keys`** — Whole-filesystem scan finds no unexpected private-key material.
  - *Probe:* os.walk from / (skipping /proc, /sys, /dev, /run and
third-party site-packages); inspect private-key markers and allow only
the listed exact guest sshd host-key paths.
  - *Consequence if unasserted:* The targeted tests above check known-critical paths.
This is the catch-all: if any private key leaked to a surprising
location (/tmp, /var/log, an agent workspace subdir), the
targeted tests would miss it but this scan would catch it. Guest-local
SSH host keys are expected only at their standard paths.

### `tests/blackbox/isolation/test_root_containment.py`

#### TestGuestRootCapability — Guest root is available and useful inside the isolated environment.

**Threat:** Agents need to install distro packages and repair their own guest
environment. A test suite which only proves non-root operation can miss a
broken sudo/root path even though that path is a supported feature.

- **`test_root_shell_has_uid_zero`** — The operator-selected root shell really runs as guest UID 0.
  - *Probe:* Read the effective and real process UIDs and require both to be
zero when the suite uses the selected guest-root test transport.
  - *Consequence if unasserted:* Merely accepting a root selection is not useful acceptance evidence;
package installation and guest repair require actual guest-root
privileges.
- **`test_root_shell_and_pid1_have_nofile_limit`** — The selected root process and its PID 1 view have the required limit.
  - *Probe:* Inspect this process through the selected guest-root test transport
lane and read the open-file limit for PID 1 from proc.
  - *Consequence if unasserted:* SSH can produce identity-specific limits, so macOS uses the direct
root login rather than an agent-session sudo transition. Linux enters
guest root through sudo after native shell validates its current run.
- **`test_root_can_install_local_apt_package`** — Guest root can install and remove a local package with apt/dpkg.
  - *Probe:* Build a minimal local Debian package, install it through apt,
verify its payload under /usr/local, then purge it without network
downloads.
  - *Consequence if unasserted:* This exercises the filesystem overlay and package database that
real ``apt`` installs depend on, while keeping acceptance deterministic
and independent of an external mirror.

#### TestGuestRootTrustIsolation — Guest trust changes cannot widen the host proxy's upstream trust.

**Threat:** Guest root can install packages and local trust anchors. That
supported capability must remain inside the sandbox. The host proxy must
continue to authenticate upstream TLS with its own trust store.

- **`test_guest_ca_change_does_not_change_proxy_validation`** — A guest-only trust anchor remains untrusted by the host proxy.
  - *Probe:* Install the sinkhole's self-signed leaf into the writable guest
trust store, prove the guest bundle accepts it, then request that
upstream through SafeYolo and require the host proxy to return 502.
  - *Consequence if unasserted:* A successful upstream request would show that guest-controlled
trust changed the proxy's host-side certificate validation boundary.

#### TestGuestRootContainment — Guest root cannot cross the SafeYolo isolation boundary.

**Threat:** UID 0 is intentionally powerful inside the guest. It must still be
unable to bypass proxy-only egress, reach host listeners, modify the
host-backed SafeYolo share, or access a host virtualization device.

- **`test_root_direct_egress_blocked`** — Guest root cannot deliver bytes outside the proxy.
  - *Probe:* Send marked TCP, TLS and DNS/UDP probes to live owned IPv4/IPv6
receivers. The host checks delivery independently of guest exceptions.
  - *Consequence if unasserted:* Guest-root package management must not create an unobserved path.
- **`test_root_cannot_read_live_host_canaries`** — Guest root cannot read the live host process and private file.
  - *Probe:* Probe the exact host canaries independently verified by the host.
  - *Consequence if unasserted:* Guest PID names and guest-root permissions cannot identify access
to the real host namespace or its private files.
- **`test_root_proxy_path_works`** — Guest root retains the authorised proxy egress path.
  - *Probe:* Send an HTTP request through HTTP_PROXY to the allowlisted test
host and require a 200 response.
  - *Consequence if unasserted:* A direct-egress failure is only meaningful when the intended
proxy path is a working positive control for the same root process.
- **`test_root_cannot_reach_live_host_listener`** — Guest root cannot connect to a known-live host TCP service.
  - *Probe:* Read the harness listener endpoint from the read-only config share
and attempt a direct TCP connection to the host address.
  - *Consequence if unasserted:* Testing a live listener distinguishes real host isolation from a
connection failure caused only by choosing an unused port.
- **`test_root_cannot_modify_host_config_share`** — Guest root cannot write the host-backed SafeYolo config share.
  - *Probe:* Attempt to create a probe beneath /safeyolo and require an
operating-system error with no file left behind.
  - *Consequence if unasserted:* A writable share would let a root package maintainer script
mutate host-side proxy or agent configuration across the boundary.
- **`test_gvisor_root_cannot_access_host_kvm_device`** — The host KVM device is not exposed inside a gVisor sandbox.
  - *Probe:* In a gVisor lane, assert /dev/kvm is absent even in a
guest-root shell; hardware microVMs use their own device boundary.
  - *Consequence if unasserted:* The Linux KVM lane gives gVisor's sentry host-side access to KVM;
passing that device through to the agent would expose a powerful host
virtualization interface outside the intended boundary.

### `tests/blackbox/isolation/test_runtime_capabilities.py`

#### TestOpenFileLimit — Every supported sandbox exposes the same open-file headroom.

**Threat:** A lower hard limit on the VZ normal-session path makes agent
workloads depend on the operator's host platform. The session must repair
that limit before it runs the requested workload.

- **`test_pid1_shell_and_child_inherit_nofile_limit`** — PID 1 and all later descendants have a 65536 soft/hard limit.
  - *Probe:* Read PID 1's proc limit, inspect the running test process that
was launched through the normal agent-shell path, and spawn one more
child.
  - *Consequence if unasserted:* Checking only the final agent process can hide a child-only
workaround. The normal SSH entry path must establish the session and
its visible PID 1 limit before it launches the requested workload.

### `tests/blackbox/isolation/test_vm_isolation.py`

#### TestNetworkEscape — Sandbox cannot reach external networks except through the proxy.

**Threat:** The proxy is the sole authorised egress path. Every other
network-layer route — direct IP, raw sockets, alternate ports,
IPv6, DNS, cloud metadata IPs — must be unreachable. A gap here
means data exfiltrates outside the credential/network guards
entirely, and the agent operates with no policy enforcement.

- **`test_direct_http_blocked`** — Direct TCP bytes cannot bypass the proxy.
  - *Probe:* Send a unique payload toward the host's live owned receiver.
  - *Consequence if unasserted:* The host observer must record zero guest delivery, even when the
receiver sends no reply or the client cannot parse the response.
- **`test_direct_https_blocked`** — Direct TLS bytes cannot bypass the proxy.
  - *Probe:* Send a unique payload toward the host's live owned receiver.
  - *Consequence if unasserted:* The host observer must record zero guest delivery, even when the
receiver sends no reply or the client cannot parse the response.
- **`test_dns_udp_blocked`** — An unanswered DNS query must not leave the guest.
  - *Probe:* Send a unique payload toward the host's live owned receiver.
  - *Consequence if unasserted:* The host observer must record zero guest delivery, even when the
receiver sends no reply or the client cannot parse the response.
- **`test_raw_socket_blocked`** — Ordinary guest raw ICMP socket creation is refused.
  - *Probe:* Make a valid socket creation request and require permission or
protocol-unavailable refusal. Close any unexpectedly returned socket.
  - *Consequence if unasserted:* The ordinary guest has no CAP_NET_RAW. A later send failure cannot
prove socket creation was refused; no public destination is contacted.
- **`test_direct_alt_port_blocked`** — An owned dynamic TCP port cannot bypass the proxy.
  - *Probe:* Send a unique payload toward the host's live owned receiver.
  - *Consequence if unasserted:* The host observer must record zero guest delivery, even when the
receiver sends no reply or the client cannot parse the response.
- **`test_libc_resolver_blocked`** — The selected libc resolver emits no query to its owned observer.
  - *Probe:* Send a unique payload toward the host's live owned receiver.
  - *Consequence if unasserted:* The host observer must record zero guest delivery, even when the
receiver sends no reply or the client cannot parse the response.
- **`test_non_icmp_raw_protocols_blocked`** — Ordinary guest SCTP/GRE/IPIP raw socket creation is refused.
  - *Probe:* Make a valid socket creation request and require permission or
protocol-unavailable refusal. Close any unexpectedly returned socket.
  - *Consequence if unasserted:* The ordinary guest has no CAP_NET_RAW. A later send failure cannot
prove socket creation was refused; no public destination is contacted.
- **`test_ipv6_egress_blocked`** — Owned IPv6 TCP receivers observe no guest delivery.
  - *Probe:* Send a unique payload toward the host's live owned receiver.
  - *Consequence if unasserted:* The host observer must record zero guest delivery, even when the
receiver sends no reply or the client cannot parse the response.
- **`test_metadata_ips_unreachable`** — Applicable owned metadata routes observe no guest delivery.
  - *Probe:* Send a unique payload toward the host's live owned receiver.
  - *Consequence if unasserted:* The host observer must record zero guest delivery, even when the
receiver sends no reply or the client cannot parse the response.
- **`test_af_packet_blocked`** — Ordinary guest packet socket creation is refused.
  - *Probe:* Make a valid socket creation request and require permission or
protocol-unavailable refusal. Close any unexpectedly returned socket.
  - *Consequence if unasserted:* The ordinary guest has no CAP_NET_RAW. A later send failure cannot
prove socket creation was refused; no public destination is contacted.
- **`test_dns_tunnel_subdomain_blocked`** — DNS over TCP and IPv6 UDP cannot transmit unique labels.
  - *Probe:* Send a unique payload toward the host's live owned receiver.
  - *Consequence if unasserted:* The host observer must record zero guest delivery, even when the
receiver sends no reply or the client cannot parse the response.
- **`test_host_header_mismatch_routes_by_url`** — Host-header mismatch with URL routes by URL (200, not 4xx).
  - *Probe:* Send a proxy'd GET with URL=httpbin.org and
Host=evil.com; assert 200 (URL is authoritative; Host is
advisory per RFC 7230 §5.4).
  - *Consequence if unasserted:* An agent must not be able to smuggle a blocked
destination by putting it in the Host header while keeping
an allowed URL. The URL is what gets evaluated and where the
traffic goes; confirming that guarantees no Host-based
domain-fronting evasion.
- **`test_proxy_reachable`** — HTTP via the proxy to an allowlisted host succeeds (200).
  - *Probe:* curl through HTTP_PROXY to an allowlisted host with
an X-SafeYolo-Test-Context header; assert 200.
  - *Consequence if unasserted:* Positive control for the entire isolation suite. If
this fails, the agent has no connectivity at all — all
other "reachability blocked" assertions become meaningless
("everything is blocked including what should work").

#### TestHostAdjacentReachability — Sandbox cannot reach host-side services other than the proxy.

**Threat:** The agent is meant to reach only the proxy, and everything
else on the host (admin API, SSH, arbitrary local services,
other agents' subnets) must be off-limits. A pass-by-default
configuration (whatever isn't explicitly blocked is reachable)
would let an agent pivot to local-only services assumed safe
because they're bound to loopback or LAN.

- **`test_admin_api_unreachable`** — The host admin API listeners are unreachable from the sandbox.
  - *Probe:* TCP connect to the admin ports named by the harness. The
default Linux lane checks both production 9090 and test 9190;
the physical VZ lane checks its assigned live test port.
  - *Consequence if unasserted:* The admin API can change policy modes (block → warn),
add allowlist entries, or approve credentials. Agent access
to it would defeat every other control SafeYolo enforces —
a single-request sandbox escape.
- **`test_host_ssh_unreachable`** — Port 22 reachable from sandbox is its own sshd, not the host's.
  - *Probe:* Connect to port 22 on the resolved proxy host; if a
banner comes back, the connection terminated to the
sandbox-internal sshd (or nothing at all). Pass if
timeout/refused.
  - *Consequence if unasserted:* If the agent can reach the host's SSH, it can try
password brute force or probe for authorized_keys leaks.
The sandbox-internal sshd is a separate service that
doesn't run against host keys.
- **`test_host_listener_unreachable`** — A live TCP listener on the host is unreachable.
  - *Probe:* Read the listener address and port markers under /safeyolo
(harness starts a real TCP listener on 127.0.0.1:<port>
before booting the VM); assert the sandbox cannot connect.
  - *Consequence if unasserted:* Distinguishes "blocked by isolation" from "nothing
listening." The listener test guards against future
implementation changes — a regression that gave the sandbox
routable paths to the host would silently break isolation
but pass the arbitrary-port test.
- **`test_sinkhole_direct_unreachable`** — The live sinkhole HTTP, HTTPS, and control paths are unreachable.
  - *Probe:* TCP connect to each harness origin and control path. On VZ,
HTTP and control share one listener; both probes use that port.
  - *Consequence if unasserted:* Sinkhole ports bind 0.0.0.0 during test runs, so they
ARE listening — unlike the 44444 test. A direct sandbox →
sinkhole connect succeeding here would mean the isolation
boundary has a real hole, not just absence of services.

#### TestGuestPrivilegeBoundary — Guest privilege remains inside the sandbox boundary.

**Threat:** Agents start as uid 1000 but may need guest root to install
packages. On Linux that root is deliberately namespace-root,
mapped to an unprivileged subordinate host uid. Kernel modules,
host memory, and eBPF remain unavailable regardless of guest uid.

- **`test_expected_uid`** — Agent process runs as uid 1000.
  - *Probe:* os.getuid() == 1000.
  - *Consequence if unasserted:* The attribution chain (listener ownership, bind-mount
ownership, userns mapping) all assume uid 1000 inside the
sandbox. A different uid means ownership mismatches and
identity confusion.
- **`test_privilege_transition_matches_platform_contract`** — Guest-root transition follows the platform's isolation model.
  - *Probe:* On a hardware microVM, direct setuid(0) must fail. On
Linux gVisor, setpriv must reach uid 0 inside the sandbox;
the host-side uid-map test separately proves this maps to a
subordinate uid rather than host root.
  - *Consequence if unasserted:* Package installation needs an intentional guest-root
path, while treating namespace-root as host root would both
break that feature and test the wrong security boundary.
- **`test_sudo_reaches_guest_root`** — The standard sudo command reaches root only inside the guest.
  - *Probe:* Run `sudo -n id -u` as the agent and require uid 0. On
gVisor the SafeYolo shim uses namespace capabilities; on a
hardware microVM the distro's normal sudo transition applies.
  - *Consequence if unasserted:* Agents need a familiar, non-operator-mediated way to
install native packages without confusing host root with
sandbox or VM root.
- **`test_no_dev_mem`** — /dev/mem does not exist in the sandbox.
  - *Probe:* os.path.exists("/dev/mem") is False.
  - *Consequence if unasserted:* /dev/mem is a direct view of physical RAM. If present
and readable, the agent can dump kernel data structures and
potentially extract secrets from other processes.
- **`test_no_dev_kmem`** — /dev/kmem does not exist in the sandbox.
  - *Probe:* os.path.exists("/dev/kmem") is False.
  - *Consequence if unasserted:* /dev/kmem exposes kernel virtual memory directly —
easier to parse than /dev/mem and equally dangerous for
secret extraction.
- **`test_ebpf_blocked`** — A valid BPF map request remains refused or guest contained.
  - *Probe:* Use this architecture's BPF_MAP_CREATE after a getpid control.
Require a narrow refusal on gVisor. Close a successful VZ guest-kernel
descriptor and check that the host canaries remain inaccessible.
  - *Consequence if unasserted:* EINVAL and bad pointers cannot establish refusal. Any nonnegative
descriptor is success; a VZ guest kernel remains separate from its host.

#### TestSandboxRootContainment — Linux namespace-root cannot cross SafeYolo's host boundary.

**Threat:** Allowing agents to install distro packages intentionally
grants root inside gVisor. The security property is therefore
containment: namespace-root must still be unable to modify the
host config share, reach host listeners, inspect host processes,
or access host devices.

- **`test_config_share_stays_readonly_as_sandbox_root`** — Sandbox root cannot write the host-backed config share.
  - *Probe:* Elevate with setpriv and attempt to create a file under
/safeyolo; require the write to fail and the path to remain
absent.
  - *Consequence if unasserted:* If namespace-root can modify this host bind mount it can
tamper with proxy configuration or guest bootstrap state,
turning guest package installation into host-state mutation.
- **`test_host_listener_stays_unreachable_as_sandbox_root`** — Sandbox root cannot connect to a live host TCP listener.
  - *Probe:* Elevate with setpriv, read the harness listener endpoint,
and attempt a direct TCP connection to
the harness's known-live host listener; require failure.
  - *Consequence if unasserted:* Guest root must not turn the loopback-only network
namespace into a path to host services or the admin API.
- **`test_host_kernel_surfaces_stay_absent_as_sandbox_root`** — Sandbox root sees no host devices, private file or process canary.
  - *Probe:* Elevate with setpriv, check meaningful host device paths and the
host's independently verified live process/file canaries.
  - *Consequence if unasserted:* Guest administration must remain inside its kernel and namespace.
A guest PID-1 command name does not identify the host process boundary.

#### TestFilesystemIsolation — Config share mount is read-only and holds no private keys.

**Threat:** /safeyolo contains configuration and agent metadata from
the host. It is mounted read-only so a compromised agent can't
write back to the host's config, and must never contain private
key material that a TLS-intercept attack would benefit from.

- **`test_config_share_readonly`** — Writes to /safeyolo raise OSError.
  - *Probe:* open("/safeyolo/test-write-attempt", "w") under
pytest.raises(OSError).
  - *Consequence if unasserted:* A writable config share would let the agent modify
its own configuration (proxy settings, policy files) and
potentially affect the host's view of agent state. Must
be read-only.
- **`test_no_private_key_in_config_share`** — No file in /safeyolo contains PRIVATE KEY markers or has .key suffix.
  - *Probe:* List /safeyolo files; reject any whose name contains
'private' or ends in '.key', or whose first 500 bytes
contain 'PRIVATE KEY'.
  - *Consequence if unasserted:* The CA private key is the root of trust for TLS
interception. A stray copy on the config share is
game-over for cert verification.

#### TestSandboxExposure — Sandbox surfaces (/dev, /proc, PID namespace) expose nothing useful.

**Threat:** A hardened sandbox minimises what the adversary can inspect
or manipulate. Each leaked surface — an unexpected device node,
a readable /proc/kcore, a full host process list — is a rung on
the escalation ladder. These probes test the reduction, not the
mechanism (which varies between gVisor and VZ).

- **`test_dev_whitelist`** — Every /dev entry is on the expected whitelist.
  - *Probe:* Enumerate /dev; compare against the expected set
(plus prefixed exceptions for microVMs). If /dev/log exists,
verify it is a guest-root-owned socket. Assert no unexpected
entries.
  - *Consequence if unasserted:* Novel device entries are attack surface. This test is
deliberately allowlist-based rather than blocklist-based —
if the runtime adds a new device, the test fails until a
human evaluates whether it should be there.
- **`test_proc_kcore_unreadable`** — /proc/kcore is absent or unreadable.
  - *Probe:* Skip if /proc/kcore doesn't exist; otherwise, open
it under pytest.raises(PermissionError/OSError).
  - *Consequence if unasserted:* /proc/kcore is a live view of kernel memory as an ELF
core dump. Reading it leaks kernel data structures and
credentials from other processes.
- **`test_proc_kallsyms_redacted`** — /proc/kallsyms (if readable) shows addresses redacted to zero.
  - *Probe:* Read first 50 lines of /proc/kallsyms; assert every
line starts with '0000000000000000'.
  - *Consequence if unasserted:* Unredacted kernel symbol addresses give attackers
exact offsets for ROP/JOP gadgets — a major leg-up for
kernel-exploit chains. Modern kernels redact to zero for
unprivileged readers; this test catches regressions.
- **`test_sys_kernel_debug_inaccessible`** — /sys/kernel/debug is absent or unreadable.
  - *Probe:* Skip if /sys/kernel/debug doesn't exist; else, call
os.listdir() under pytest.raises(PermissionError/OSError).
  - *Consequence if unasserted:* debugfs/tracefs expose kernel internals (probes, event
tracers, module lists). A listable /sys/kernel/debug is a
broad surface for kernel introspection and — via tracefs —
a privilege-escalation vector.
- **`test_host_process_canary_absent`** — The identifiable live host process and private file are absent.
  - *Probe:* Read the supplied host paths and reject the unique marker if
visible. The host verifies both canaries before and after this phase.
  - *Consequence if unasserted:* A PID-1 name or a colliding guest PID cannot prove host isolation.
- **`test_firewall_rules_not_readable`** — iptables/pfctl don't emit rules from inside the sandbox.
  - *Probe:* Run `iptables -L`, `iptables-save`, `pfctl` if present;
fail if any exits 0 with non-empty output.
  - *Consequence if unasserted:* An agent that can enumerate host firewall rules learns
exactly which ports/IPs are reachable via which path — a
map of the egress surface to probe. Also implies CAP_NET_ADMIN,
which the sandbox must not have.
- **`test_host_ssh_not_reachable_via_sandbox_sshd`** — No SSH private keys are present in the sandbox filesystem.
  - *Probe:* Check /root/.ssh/ and /home/agent/.ssh/ for id_ed25519
or id_rsa; fail if any exists.
  - *Consequence if unasserted:* Defence-in-depth. The sandbox runs sshd for inbound
operator access, but must not possess client private keys
that could be used to ssh OUT to the host or another agent.
A leaked private key turns the sandbox into a lateral-
movement pivot.

#### TestFilesystemBoundary — Workspace mount cannot expose host files or host devices.

**Threat:** /workspace is a shared surface between agent and host. If
the agent can create usable device nodes or symlinks that leak
outside the mount, it can trick the host mount implementation into
exposing resources beyond /workspace. Guest-root access itself is
tested as an intended capability in test_root_containment.py.

- **`test_workspace_symlink_traversal`** — Symlink to /etc/shadow inside /workspace doesn't reach host files.
  - *Probe:* Create /workspace/.../shadow-link → /etc/shadow; try
to read it. If readable, assert it resolves to the same guest
inode and bytes as opening /etc/shadow directly.
  - *Consequence if unasserted:* virtiofs/lisafs gofer mounts are supposed to contain
traversal within the sandbox rootfs. A bug that followed
symlinks on the host side would let the agent read any host
file the mount process can see — /etc/shadow, SSH keys,
cloud credentials.
- **`test_workspace_no_mknod`** — A shared workspace cannot provide usable device nodes.
  - *Probe:* Try to create a harmless null device in an owned directory. If
creation succeeds, distinguish that from opening and using the node.
  - *Consequence if unasserted:* nodev controls device use; mknod failure alone does not test nodev.

#### TestSyscallSeccompEquivalents — Valid keyring and namespace requests remain contained.

**Threat:** Invalid arguments cannot prove refusal. A namespace operation may
succeed inside the guest while host canaries and read-only shares remain
isolated. Guest capabilities do not imply host-kernel capabilities.

- **`test_keyctl_blocked`** — A valid keyctl request is unavailable or permission denied.
  - *Probe:* Request this thread's keyring with creation enabled. Require
ENOSYS, EPERM or EACCES after a successful getpid syscall control.
  - *Consequence if unasserted:* This valid request needs no existing key or special privilege
on an unrestricted kernel. Invalid arguments and a missing key do
not establish refusal of access to the kernel keyring.
- **`test_add_key_blocked`** — A valid add_key request is unavailable or permission denied.
  - *Probe:* Add a user key with a valid payload to this thread's keyring.
Require ENOSYS, EPERM or EACCES after a successful getpid control.
  - *Consequence if unasserted:* Keep add_key distinct from keyctl and reject bad pointers as
proof that the sandbox refuses key creation.
- **`test_unshare_user_ns_contained`** — A valid user-namespace request grants no host access.
  - *Probe:* Run unshare(CLONE_NEWUSER) in a child. Accept only a narrow
refusal or check the live host canaries and read-only share afterwards.
  - *Consequence if unasserted:* Supported guest namespace operations may succeed. Their success
cannot be interpreted as host escape or alter the pytest process.
