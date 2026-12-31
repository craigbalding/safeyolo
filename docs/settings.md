# Settings reference

Use `config.toml` for runtime settings and `policy.toml` for host policy and
named controls. Relative paths belong to the directory containing the selected
configuration or policy file. The loader never reads `config.yaml`,
`addons.yaml`, or a generated `native.json` as a fallback. Unknown configuration
keys and old addon keys produce validation errors.

This inventory binds #816 P2 once to starting source
`4344e9928ac7808ec1d63aa071932a085ee0ce32`. It covers the effective inputs in
`cli/src/safeyolo/config.py`, `rust_proxy.py`, the native `Config`, detector
settings, and native host readers. It records remaining consumers owned by
#817/#818. The inventory does not claim those separate host/helper outcomes.
See [policy commands](installation.md#check-show-and-apply) for policy operations
and [installation](installation.md#install-and-start) for setup.

The responsibility map and release bindings below retain the Python-to-Rust
implementation history and revision-specific proof. In those sections,
“native” names that implementation distinction. For current configuration
keys, go to [runtime settings](#runtime-settings).

The retired `agent_map_file` key is ignored when reading an existing
`config.toml`. New configurations omit it. The proxy does not read that file
or use its entries to identify an agent. Listener configuration supplies the
owner and source IP.

## Operator entry responsibilities

[Native operator commands](operator-guide.md) use one selected instance and
session-local target. This map records the reached entries and native package
relationships. The release reconciliation starts from integrated source
`062b49b5e25cb757aa62eb3fd233e0ce4ed01ed8`. The selected clean candidate and
packages must record their own source identities; this baseline is not a
claim that earlier packages were built from final candidate F.
Source inspection does not establish installed terminal, workflow or execution
coverage. Each accepted result below retains its actual tested revision.

| Entry | Native owner and retained boundary |
| --- | --- |
| Direct `traffic`, `approvals`, `logs`, `diagnose` | `proxy/src/bin/safeyolo.rs` dispatches to `operator_commands.rs`. `native_client.rs` shares the existing policy transport. Direct traffic reads carry explicit selection; they do not inherit or change a viewer's scope. Logs/diagnosis retain local access when the API is unavailable. |
| `inspect` | The same native dispatch reads configured identities and existing approved Factory role mappings. State/evidence/decisions use the current Admin owners. Selection belongs only to this terminal session. #820 owns provisioning and workflow launch. |
| Inspect `attach` | Fixed delegation to the same installed native CLI's `agent attach`, with the selected configuration/name. #817 owns that command, terminal transport and actual effects. This entry reuses that operation and adds no lifecycle implementation. |
| `helper show`, `diagnostic`, `prepare` | Native Agent API client, using Helper's existing proxy/token or its granted Unix socket. Shared identity, evidence and approval owners enforce selected reads and typed preparation. No operator credential enters Helper. |
| Commander decision/reconnect | Swift `MutationPlan`, `SafeYoloClient` and the common native resolver. The client reads known approval IDs again after reconnect. An unavailable read stays unavailable; a lost mutation response is not reposted. |
| HTTP/WebSocket body and exports | Existing process-owned traffic view/exporter; retained `raw`, `raw_request`, `raw_response`, `curl`, `httpie`, `har`, `zhar`. Native selection/body/transcript/file consumers replace the Python presentation. One HTTP exchange and one WebSocket transcript supply the finite consumer checks. |
| Retired presentation | `commands/traffic.py`, `traffic_inspector.py`, the hidden `tmux traffic` / `return-to-agent` adapters and their UI-only tests are removed. Native tmux launchers retain the command session; operator evidence and decisions use the native inspect/approvals paths. Pane navigation, tail/pins, formatting and marked batch exports belonged to that UI. The chosen native path retains selected evidence and all seven exports. Python API/blackbox transport remains test tooling at this boundary. |

The reached #818 helper replacements use the same entry map:

| Entry | Native owner, removed caller and remaining work |
| --- | --- |
| Coord room/client, MCP stdio and supervised Codex/Pi turns | `coord_rooms.rs` provisions the existing SQLite/JetStream schema and pinned NATS lifecycle. `coord_tools.rs` uses the existing Agent API identity/authorization. `coord_supervisor.rs` owns the bounded checkpoint and invocation. No second server, task store or transcript is introduced. |
| Harness state and role staging | `coord_setup.rs` validates native host/guest source identity and stages command, context, permissions and approved role bindings. It replaces `contrib/codex-coord-supervisor.py`, `contrib/safeyolo-coord-mcp.py`, `contrib/lib/stage-codex-state.py` and `contrib/lib/stage-factory-supervisor.py`; their package entries and reached shell/recovery/guidance callers are removed or redirected. The same checked runtime serves ordinary Codex/Pi repository context. Native `claude-state` selects host identity fields, preserves agent MCP/configuration and merges host preferences, workspace trust and permission defaults on setup/reapply. Existing agent-local credential provenance and guest shell rules remain. |
| Operator send, chat and room/event watch | `coord_operator.rs` uses the existing local operator publication/read/wait owners in `agent_api/coord.rs`. `coord_timeline.rs` replaces `contrib/watch-agent-room.py`; `watch_backlog_factory.sh` and the local JSONL review viewer invoke the same installed CLI. Scripted UTF-8 inputs, draft-safe chat, terminal-control display, optional redaction and canonical JSONL share that path. The reached Python send/chat implementations and their launch guidance are removed. |
| Mattermost exchange and semantic actions | `mattermost.rs` implements the installed native `coord mattermost check/run` path with the existing local operator Coord owner, a private SQLite delivery ledger and the bounded loopback callback listener. Replaced production `coord/mattermost.py`, `coord/mattermost_actions.py` and their Python CLI registration are removed. The original Python fixtures remain test-only. [Native operator guidance](coord-mattermost.md) describes fresh state, ingress, stop/restart and unknown-outcome reconciliation. G6's Mattermost portion and reached G7 removal retain independent acceptance at `258e2a3b`. |
| Dispatch requests and public output | `proxy/src/dispatch/request.rs` uses the existing native operator principal, Coord publication and locked date ledger. `dispatch.rs` and `dispatch/site.rs` own deterministic generation and site validation. Native commands and CI replace the Python trigger, generator and checker; their former implementations remain only under `tests/legacy_dispatch`. See [Dispatch generation](dispatch-generation.md) and [delivery/publication](dispatch-publication.md) for commands, authority and uncertain-delivery recovery. Whole-source independent acceptance and G6's Dispatch portion retain acceptance at `660cd26a`. |
| Completion notes, Factory proposals and guest exchange | Native `completion_notes.rs` and `factory_proposals.rs` supply retained-message ingestion and bounded Relay proposal operations through the host and guest Coord CLI. They reuse existing readers, strict JSON parsing, file locking and atomic writes. The replaced Python libraries remain test-only; native Dispatch consumes only the final public manifest. The completion-note/proposal increment retains independent source acceptance at `1d44f215`. [G2/G4 and Ubuntu guest Coord/Agent API exchange are independently accepted](https://github.com/craigbalding/safeyolo/issues/818#issuecomment-6069015603) with driver `f51a765bbb48e475608012e809d3b7f4e596da4a`, installed native `f88f3f825d7406a49e77f70f2beca071a3149b04/production` and Codex `0.160.1`. These are separate identities. G5 retains its accepted result at `ab3651c3`. [G7's physical VZ initialization, native staging and same-run exchange are accepted at `594630519`/debug](https://github.com/craigbalding/safeyolo/issues/818#issuecomment-6090918076), with Swift development signing and release optimization. #818 is complete at its recorded revisions; final package/dependency/process coverage remains with #822. |
| Factory, Demo and repository mapping | #820 supplies native contract validation/approval, preparation, login, run, doctor, send/history and stopped-work release in `factory.rs`. It reuses native host lifecycle, operator publication, Coord rooms and the checkpoint decoder. Ordinary and Factory Codex/Pi context select the native `safeyolo-coord repo-map` command and the installed workflow skills. The replaced Python Factory entry/doctor/recovery helpers are removed. [W4's installed handoff and W5's ordinary restart are accepted at `73ba3231`](https://github.com/craigbalding/safeyolo/issues/820#issuecomment-6036872352). That handoff required an operator header correction; its original G4 telemetry limit remains. Native Demo supplies the task-first `demo.rs` entry, authentication reuse and owned fixture/workspace cleanup. [W1 is accepted from real-model `b5451c2d`/production and controlled completion `4b40c521`/production](https://github.com/craigbalding/safeyolo/issues/822#issuecomment-6083223408). The latter is not a new live-model result. [W6 completes the entry/removal outcome at integrated `00ca2ab4`](https://github.com/craigbalding/safeyolo/issues/820#issuecomment-6085095983); final F applicability remains with #822. |
| Native package build/install | [The shell producer](../scripts/build_host_packages.sh) builds or consumes the three host executables and the Linux guest pair from one clean source/profile. [The shared verifier](../scripts/native_package.sh) checks executable architecture, host identity, guest identity/checksum receipts, package source, minimum runtime and `SHA256SUMS`. [The source installer](../install.sh) and unpacked bundle's `install.sh` both reach [the same installer](../scripts/install_native.sh). It copies native assets, initializes fresh TOML/trust/tokens, selects `assets/services` and `data/services`, and stages separately prepared platform inputs. No wheel, Python environment, old installer or compatibility import supplies this path. The bundle also supplies tmux/private libraries, guest boot scripts, launchers, skills, services and setup inputs. Swift owns VM metadata/signature validation. Final R1–R8 remain open. |
| Removed Python product and retained test tooling | The shared completion-note/Factory proposal production libraries are replaced by the native Coord commands; original Python behavior fixtures remain test-only. The native bundle supplies operator send/chat/watch and both native adapters: Mattermost exchange and Dispatch request/generation/checking. Claude host setup and all Codex/Pi repository context use native operations. The replaced `repo_map.py` remains only as a test reference; the native package excludes it and the product wheel is removed. The Lab controller uses the native evidence capture/redactor in `guest/command/src/lab_evidence.rs`, staged by `proxy/src/cli_commands/lab.rs`; its reached helper path no longer requires Python. The source `install.sh` now delegates to the same accepted native installer. The Python CLI entry, wheel build metadata and production Python modules are removed. Python references under `tests/reference` are reached only by protocol/storage/schema fixtures and controlled test-state producers; the former CLI entry and command modules are deleted. Maintained installed runners select native bin/assets, TOML, native commands, actual process/guest ownership and receipts. `build_host_packages.py` remains CI debug tooling. Final #822 R5/R7 installed journey and process/dependency audit remain open; a source binding is not their acceptance. |
| Seatbelt SSH client | Bash `contrib/macos-seatbelt-agent/configure-client` discovers an installed host CLI or the existing staged Linux `safeyolo-coord`. Both invoke the same `ssh_proxy.rs` CONNECT relay, replacing `ssh-via-proxy.py`. Existing host-key pins, private key verification, dedicated known_hosts, managed-file backups, HTTP(S) proxy/CA selection, TLS checks, binary bytes, half-close and refusal are retained. No direct fallback or new credential authority is introduced. |
| Optional contrib examples | The unreached Python ntfy notifier/action and custom log-monitor examples are deleted; their README files now point to the retained native operations. The unused `scripts/generate_fingerprint.py` helper for the old `policy.yaml`/installation layout is removed. Native `services approvals` reports credential fingerprints and `credentials approve` consumes them. The optional ntfy push buttons, custom summaries and standalone pre-request fingerprint utility are retired; existing native logs/traffic/approvals and accepted Mattermost/Dispatch remain. No native package producer or launcher called these helpers. |
| Credential and service entry | The accepted #819 implementation from PR931 at `af5cdba42f4b291e36fa7801b5a238989b1be56f` is reconciled with the current native Admin client and policy transaction. `credentials` and `services` use the same encrypted store, gateway and service catalogue; maintained access/continuity fixtures seed through the matching native CLI. See [native credentials](credentials.md). Frozen PR931 and its original evidence remain intact. C3's real 1Password result remains open; this source integration does not establish real-provider or final installed acceptance. |
| Guest boot, command construction and harness staging | `host_boot.rs` stages the shipped Bash boot scripts, skill tree and native `safeyolo-guest` in the read-only `/safeyolo` share. `host_platform/guest_commands.rs` writes native command/state payloads; `host_platform.rs` and `host_lifecycle.rs` select runsc or the signed VZ helper, native supervision, tmux and shell/SSH/socat transports. [Host setup](../contrib/HOST_SCRIPT_GUIDE.md) selects installed host/guest Coord artifacts through `contrib/lib/stage-coord-native.sh`; the Linux guest Coord executable lives at `/home/agent/.safeyolo/safeyolo-coord`, not the ordinary config share. Lab stages the native evidence/redaction helper and embedded shell launchers. Direct/absolute helper paths, shebangs, generated shell commands and `include_bytes!` inputs belong to this same production path. |
| Shipped skills and workload tools | The package ships the managed skill tree, baseline, services, launchers and shell/TypeScript setup inputs. It excludes the repository-only `github_checks.py`, its instructions and Python bytecode. The read-all token recipe uses shell and `/dev/urandom`. `mise-shell-host-setup.sh` prints `mise use -g python@3.12` inside a quoted welcome-message heredoc; it does not execute that command. Guest-tool guidance and optional Kali/Alpine rootfs builders offer Python for operator workloads. Those tools are separate from SafeYOLO's native boot/control requirements; they do not supply a Python-unavailable acceptance filesystem. |
| Build and dependency consumers | `proxy/Cargo.toml`/`Cargo.lock` and `guest/command/Cargo.toml`/`Cargo.lock` own Rust dependencies; their build identity hook is Rust. `tree-sitter-python` compiles a native grammar selected by `repo_map.rs`, not an interpreter. The scanner's generated Python-semantics tables are static data; their Python generators under `proxy/tools` are validation tooling. `vm/Makefile` builds metadata with Swift and signs the native VM helper; its Python subprocess calls are confined to test targets. The shell assembler resolves tmux's private library closure with `ldd` or `otool`. Actual final binaries and loaded libraries still require the installed dependency/execution check; package names or symbol searches alone do not exclude embedding. |
| Test and validation Python | `pyproject.toml` declares `safeyolo-tests` with `package = false`; `uv.lock` supplies frozen test dependencies. `tests/reference`, legacy behavior fixtures, blackbox drivers, Cargo test oracles, fuzz/experiment tools and repository checks run outside product execution. `scripts/build_host_packages.py save-debug` only retains CI debug outputs; it is not the native package producer. Optional repository GitHub-check tooling is not shipped. Python in these paths does not provide a product fallback. |
| Codex launcher dependency and supply-chain disposition | The package copies `contrib/codex-command.sh`; ordinary Codex setup stages it as `.safeyolo-command` and `.safeyolo-interactive-command`, coordinated setup wraps the same payload, Factory checks that staged payload, and Lab and Demo embed it in their executables. The default now uses mise’s Aqua backend and the complete upstream native package, without Node/npm acquisition. It verifies the release asset digest, checks Codex and its required companion executables, and preserves agent-local configuration and authentication ownership. The [host-script guide](../contrib/HOST_SCRIPT_GUIDE.md#claude-and-codex-installation-and-updates) describes release delay, native pins, update notices and explicit legacy npm selections. The earlier selected-version, registry-digest and missing-payload assessments at [PR955 `befc4dd0`](https://github.com/craigbalding/safeyolo/issues/818#issuecomment-6050968740) and [`ef8a80dc`](https://github.com/craigbalding/safeyolo/issues/818#issuecomment-6075596213) retain their tested npm-route scope; they do not accept this later native change. Medium [Scorecard558](https://github.com/craigbalding/safeyolo/security/code-scanning/558) remains OPEN under Relay ownership. Release metadata is the native trust source; registry metadata remains the legacy npm trust source. Missing advertised integrity, independent publisher authentication, immutable transitive trees and arbitrary same-version home edits retain the earlier assessment’s limits. Sylab owns applicable scan verification; reassess a material launcher/install/selection change. This disposition is not scanner closure, suppression, an exposure waiver or a new update restriction. |

The shipped [read-all flow-token recipe](../cli/src/safeyolo/agent_context/skills/safeyolo/references/agent-api.md#provision-a-read-all-flow-token)
uses host shell primitives and `/dev/urandom` in place of inline Python. The
same reference and its connected graphs select the native trace `control`
and `control_disabled` fields. Installed graph-gap reporting needs no repository
renderer. These are shipped R5/R7 guidance corrections; their changed package
inputs retain their own source revision and do not relabel earlier installed
results or complete the final Python-unavailable journey and execution audit.

The obsolete wheel publication path is removed: `host-packages.yml`,
`scripts/publish_host_packages.py`, the wheel installer verifier and their
publication-only tests. Those consumers still requested the retired Python
build/uv-wheel layout and did not provide native packages. The CI-only
`build_host_packages.py save-debug` retains verified development runtimes from
a full manual native contract run when `debug_runtimes` is selected. The shell package producer and installer are unchanged. Public
release publication remains stopped; this removal adds no replacement publisher.
The obsolete Python software bill of materials (SBOM) workflow `release.yml`
and the root `sbom` dependency group are retired. A unified SBOM does not yet
exist. Native SBOM generation, release attachment and attestation remain deferred
to v1 release preparation in [#920](https://github.com/craigbalding/safeyolo/issues/920).
Retirement does not restore release SBOM generation or attestation.

The raw formats retain forensic observations, command formats retain displayed
requests, and HAR/ZHAR retain interoperable archives. The existing native exporter
already supplies them. Their cost here is native selection and one consumer check
per format; no exporter redesign is needed. This applies #821's operator-directed
first-handoff retention decision. The old keyboard UI is retired because the
chosen continuous path uses the same small native command session for state,
evidence and approvals. Capture, policy and canonical outcome owners are retained.

## Installed release bindings

Use the [normal install → start → use path](installation.md#install-and-start).
The source relationships above prepare final #822 R5/R7 reconciliation; they do
not select F or accept R1–R8. Public release publication remains stopped.

For later execution, use a clean checkout of the selected full source commit.
`BUNDLE` is its verified unpacked native bundle, `PLATFORM_ASSETS` contains the
prepared guest tree/images, and `ROOT` is a fresh disposable instance directory.
Build with `scripts/build_host_packages.sh --output DIRECTORY
--runtime-artifacts DIRECTORY`, adding matching `--artifacts` and
`--guest-artifacts` when reusing built binaries. macOS additionally requires
`--vm-artifacts` with the signed helper, metadata, symbols and Linux terminal
receipts. The [build reference](installation.md#build-a-bundle) states
these inputs. For this disposable witness, install its command entry below
`ROOT/commands` to preserve the host's ordinary command. Select the installed
executable with `ROOT/bin/safeyolo --instance-dir PATH` for subsequent witness commands.
Normal operator installation and command discovery remain in the linked
installation guide. Install through the existing command:

```sh
./scripts/install_native.sh --instance-dir "$ROOT" --command-dir "$ROOT/commands" --bundle "$BUNDLE" --platform-assets "$PLATFORM_ASSETS"
```

Record the bundle's `package-info`, executable identities and observation
revision separately from the test-driver revision. Installed `f88f3f82` with
entry `dba93380` remains the [accepted bounded Ubuntu Python-unavailable journey](https://github.com/craigbalding/safeyolo/issues/822#issuecomment-6074196413),
with its reported public/private and guest/static limits. It is not a package
built from the current source or F.

| Required relationship | Existing invocation and remaining observation |
| --- | --- |
| R1 package/install failures and recovery | On each supported host, use `tests/proxy_contracts/native-package-journey.sh BUNDLE STATE FREE_ADMIN_PORT` with a disposable writable bundle, fresh disk-backed state parent and permitted free port. The witness creates two roots, checks missing-proxy refusal/restoration and occupied-endpoint refusal without harming the other root, then status/identity/doctor and owned stop. It does not boot a guest. The maintained installed lanes supply the guest observations. |
| R3 continuous guest/operator path | Reuse applicable child results and the full lane's `access`, `lifecycle` and `continuity` observations. `installed_access.py` binds the retained HTTP export to `raw_request`. The accepted Ubuntu G2/G4 driver is `tests/nested-linux/operator_coord_acceptance.py --instance-dir PATH --agent AGENT --peer PEER --commit FULL_SHA`, using two already booted guests and provisioned Codex. Reuse its recorded native Coord/Agent API exchange when those inputs remain applicable; `installed_guest_commands.py` supplies G1 supervision/recovery, not that Coord result. Native attach, independent shell, desktop presentation/missing-target reporting and same-instance stop/restart must be observed where a child or lane has not already supplied them. Use the commands in [native host guidance](installation.md#configure-and-use-an-agent) and [operator guidance](operator-guide.md), with the selected installed executable/root. A host-only socket fixture does not supply guest effects. |
| R4 Demo, Lab and Factory | Use installed `safeyolo demo`, `safeyolo lab` and the [Factory check/approve/prepare/login/run/restart commands](factories.md#fresh-setup-check-approve-and-run). [W1 at `b5451c2d` plus `4b40c521`](https://github.com/craigbalding/safeyolo/issues/822#issuecomment-6083223408), [W3 at `35df27b1`](https://github.com/craigbalding/safeyolo/issues/820#issuecomment-6034124246) and [W4/W5 at `73ba3231`](https://github.com/craigbalding/safeyolo/issues/820#issuecomment-6036872352) supply accepted installed Ubuntu results at those revisions and limits. Compare their native package, embedded Codex launcher, skill tree, staging and protocol inputs with F; repeat only an affected installed relationship. Deterministic fixtures count only under R4's reuse rule and are never a new live-model pass. On macOS, check registration of all three entries and compare [G7's installed `594630519` staging/guest-start result](https://github.com/craigbalding/safeyolo/issues/818#issuecomment-6090918076) with F before reuse. |
| R4 assistance and external resolver | The existing [installed real-Helper invocation](../tests/blackbox/README.md#installed-shared-approval-witness) binds U3's human-decided action. [U3/U7/U8 and cross-client U6 are independently supported](https://github.com/craigbalding/safeyolo/issues/821#issuecomment-6073857108) at native backend `a8e3648e`, executed driver `a0d0d72c` and Commander `cb587fcc`; compare their relevant package/launch/staging/client inputs with F before reuse. The [running-Helper model-unavailable relationship is independently accepted](https://github.com/craigbalding/safeyolo/issues/821#issuecomment-6074970483) at that native backend with driver `ac53f3df`; compare its actual launch, policy and model inputs with F before reuse. C3's actual host `op`/authentication/synthetic-item result remains missing under #819. `tests/proxy_contracts/test_native_onepassword_cli.py::test_real_onepassword_resolves_only_after_host_approval` supplies the existing bounded provider witness; set `SAFEYOLO_NATIVE_BUNDLE` to the selected verified bundle so the fixture installs that package instead of building from default debug artifacts. Retain its declared host authentication setup, process-boundary controls and secret-free observations. |
| R5 process/dependency coverage | During installed R1/R3/R4, observe the actual launched descendants and correlate shebang/interpreter/inline shell/embedding relationships with this map and final package inputs. Reuse the [bounded journey and detector procedure](../tests/blackbox/README.md#journey-with-python-unavailable) where applicable. PID-1 boot/login/recovery and generated `/run` inputs were outside the accepted selected guest trace; static source evidence is not a dynamic observation. On the actual macOS launch path, record the selected CLI, signed VM/terminal helpers, guest assets, Commander/SSH transport and `otool` library closure plus the execution scope actually observed. No Mac or final-F coverage follows from the Ubuntu result. |
| R6 two-instance isolation | Reuse [Ubuntu H6 at `ee75dabcc`/production](https://github.com/craigbalding/safeyolo/issues/817#issuecomment-6026266001) and [physical VZ H6 at `594630519`/debug](https://github.com/craigbalding/safeyolo/issues/817#issuecomment-6092568570) only where their path, process, endpoint and packaging assumptions still apply. Those results include A stop/cleanup/restart with B's saved data, actual identities, fresh response and scoped history preserved. The host-only package witness does not supply the guest/session relationship. Repeat a missing or affected check using R3's instances where practical. |

Final execution still has concrete prerequisites. #821's corrected
model-negative driver `ac53f3df` and its installed U6 result retain their
[accepted revisions and limits](https://github.com/craigbalding/safeyolo/issues/821#issuecomment-6074970483).
Earlier positive U3/client results remain valid within their recorded limits.
#817, #818, #820 and #821 are complete at their recorded revisions. The final
#817 witness used CLI/proxy `062b49b5`/debug over retained `594630519` components;
its [accepted component overlay](https://github.com/craigbalding/safeyolo/issues/817#issuecomment-6094268859)
is not a one-revision distribution. Final F needs matching native package inputs
and the remaining R1–R6 observations. #819 C3 still needs an authorized isolated
authenticated setup with verified access confined to synthetic data. Its
[operator hold](https://github.com/craigbalding/safeyolo/issues/819#issuecomment-5993961327)
forbids live personal/production sign-in and account, token or vault creation.
Sylab owns that setup/execution when supplied; a fake resolver cannot accept C3.
Neither this hold nor final packaging reopens accepted child outcomes.

For R2, set `F` to the selected full commit before execution. Supply the native
bundle/platform bindings described in the [maintained suite](../tests/blackbox/README.md#run-installed-sections-with-one-preparation).
Run these three commands on their respective disposable hosts: supported
Ubuntu with actual systrap, a fresh libvirt guest with actual KVM, and physical
Apple Silicon with actual VZ. Consume each maintained section and owned-cleanup
result. These commands are bindings for later execution, not runs performed by
source reconciliation:

```sh
./tests/blackbox/run-installed.sh systrap --install-commit "$F"
./tests/blackbox/run-installed.sh kvm --install-commit "$F"
./tests/blackbox/run-installed.sh vz --install-commit "$F"
```

## Coord listener ports

The `coord start` command accepts `--client-port PORT` and
`--monitor-port PORT` for the selected instance. Both listeners bind to
`127.0.0.1`. Explicit ports must be distinct integers from 1 through 65535.
Each omitted port uses its ordinary default: client 4222 or monitor 8222.
With `SAFEYOLO_NATS_TEST_INSTANCE` set, each omitted port is assigned dynamically.

On the host, use the account that owns the two initialized roots. The
following example uses the executable installed by the
[installation](installation.md#install-and-start) at
`$HOME/.safeyolo/bin/safeyolo`. Roots `$HOME/sy-a` and `$HOME/sy-b` must
already exist. If your installed executable is elsewhere, replace its path;
keep the two explicit roots unchanged. The four example ports must be free and permitted by the host
policy. Start Coord before starting each proxy:

```sh
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/sy-a" coord start --client-port 14222 --monitor-port 18222
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/sy-b" coord start --client-port 24222 --monitor-port 28222
```

Each command returns its owned process identity and observed client/monitor
ports. Room commands, Agent API clients, status and stop use that
instance's endpoints. A compatible live server is reused. A conflicting
explicit port is refused without changing or stopping the live server.
Use `safeyolo --instance-dir PATH coord stop` before changing its listener ports.
Repeat explicit ports on each new start; these options do not change
`config.toml` defaults. `coord status` reports the selected instance's current
process and ports. `--binary PATH` retains its reviewed NATS binary pin.

## Runtime settings

All entries below are retained. Configuration values override built-in defaults.
Audit, trace, capture and Command Centre settings override the corresponding
legacy environment settings. Proxy/CA environment variables remain available to
host tools. File paths are strings; integer ports are in the existing 0–65535
range. Port zero selects an ephemeral Admin listener, while an enabled Command
Centre events listener requires a nonzero port.

The proxy loads these values through `native_config::read`. Audit, trace, capture
and operator listeners keep their startup settings; restart the process to change
those settings. Policy apply reloads policy controls without restarting. Storage
pruner limits retain the existing positive-value requirement.

Capture byte/preview limits retain the existing negative slice handling.
A nonpositive capture queue size retains unbounded mode. These values are
passed to the existing storage/queue owners without a new positive-only rule.

| New config.toml key | Type and default | Starting input and consumer |
| --- | --- | --- |
| `listeners` | Array of tables; `[]` | Generated listeners; UDS listener preparation. Each table has string `agent_id`, `socket_path`, and optional `source_id`. The listener supplies identity; `source_id` supplies the declaration slot. |
| `data_dir` | Path; `data` | Generated runtime directory; HMAC, Agent API and durable instance identity. |
| `policy_file` | Path; `policy.toml` | Policy path; shared policy compiler and watcher. |
| `admin_port` | Integer; `9090` | `proxy.admin_port`; loopback Admin listener. |
| `admin_api_token_file` | Path; `data/admin_token` | Generated operator token path; Admin authentication and CLI. |
| `readiness_file` | Path; `data/ready.json` | Generated readiness path; accepted process/listener marker. |
| `audit_log_path` | Path; `logs/audit.jsonl` | One event log for operational, security and diagnostic events, through the canonical audit writer. |
| `vm_incidents` | Table; defaults below | Managed macOS VZ agent console, progress observations and retained evidence. Settings apply at the next explicit agent start. Existing running helpers retain their captured settings. |
| `circuit_state_file` | Path; `data/circuits.json` | Generated circuit snapshot path; existing circuit state owner. Empty disables snapshots. |
| `gateway_builtin_services_dir`, `gateway_services_dir` | Paths; `builtin-services`, `services` | Standalone init creates these directories; the installer selects `assets/services` and `data/services`. Operator definitions override builtins by name. CLI and delivery read the same accepted catalogue. Set both together. |
| `onepassword_executable` | Absolute host executable path; absent | Optional 1Password resolver, after service/policy/approval checks. Authentication stays in the host environment. Restart after changing it; local credentials do not need it. |
| `protected_host_directories` | Path array; `[]` | extra-mount validation refuses writable sources at these resolved directories or descendants before save and startup. `mount protect`, `unprotect` and `list` select persistent protection in the same file. A directory may be designated before it exists. Workspace shares and running sandboxes are unchanged. See [protected host directories](CONFIGURATION.md#protected-host-directories). |
| `parent_proxy`, `upstream_ca_file` | URL/path; absent | `proxy.upstream_proxy`, `proxy.upstream_ca_cert`; upstream transport and trust loader. |
| `parent_proxy_agents` | String array; `[]` | Applies an optional trusted-agent filter to the shared parent. Omitted/empty applies no agent filter. If `parent_proxy_hosts` is also populated, both filters must match. Without `parent_proxy`, the list has no effect. See the [configuration example](CONFIGURATION.md#runtime-settings). |
| `parent_proxy_hosts` | Domain Name System (DNS) hostname array; `[]` | Applies an optional exact destination filter to the shared parent. Omitted/empty applies no host filter. Matching ignores ASCII case and one final root dot; entries use the existing hostname/IDNA validation. Invalid entries are rejected. IP, wildcard, suffix, URL and port filters are not supported. Without `parent_proxy`, the list has no effect. |
| `target_ip_mappings` | Array of tables; `[]` | Selects an IPv4/IPv6 `ip` for an exact DNS `host`. Optional `port` and `agents` restrict the scope. The requested port is preserved. Conflicting operator scopes or client/operator endpoints are rejected. Direct connections and parent CONNECT use the selected IP; TLS and policy retain the logical hostname. Restart after edits. See [selection and conflict rules](CONFIGURATION.md#select-a-target-ip). |
| `tls_ca_file` | Path; absent | Generated signing CA path; TLS interception. |
| `ignore_hosts` | String array; `[]` | `proxy.ignore_hosts`; existing exact TLS bypass entries. |
| `via_token` | String; absent | `proxy.via_token`; existing Via-loop detection. Explicit values retain RFC-token validation. |
| `admin_shield_extra_ports` | String; empty | Generated/host input; existing local Admin endpoint shield. |
| `agent_api_enabled` | Boolean; `true` | Generated setting; reserved-host Agent API. |
| `sse_streaming_enabled`, `sse_stream_json` | Booleans; `true`, `false` | Existing streaming inputs; response streaming consumer. Host exceptions remain policy. |
| `flow_store_enabled`, `flow_store_db_path` | Boolean/path; `true`, `logs/flows.sqlite3` | Generated capture inputs; existing FlowRecorder and FlowStore. Context and evidence authority still govern capture. |
| `flow_pruner_max`, `flow_pruner_max_body_bytes` | Integers; `5000`, `1073741824` | Existing inspector inputs; existing FlowStore pruner. Active flows remain retained. |
| `resource_diagnostics` | Table; see [resource diagnostic settings](#resource-diagnostic-settings) | Idle resource observations, bounded recent history and material-event thresholds. These settings do not impose execution quotas or automatic repairs. |
| `collaboration.max_participants`, `collaboration.max_message_bytes` | Integers; `8`, `1048576` | New approved collaboration rooms. The message bound counts UTF-8 body bytes. Zero skips the body check; HTTP/envelope/broker bounds still apply. |
| `collaboration.default_ttl_seconds` | Integer; `3600` | Collaboration deadline measured from the request. Nonpositive defaults select 3600. See [collaboration limits](../cli/src/safeyolo/agent_context/skills/safeyolo/references/agent-api.md#approved-collaboration-rooms). |
| `capture.max_request_body_bytes`, `capture.max_response_body_bytes` | Integers; `1048576`, `4194304` | Former flow-store tuning; FlowStore body limits. |
| `capture.max_websocket_store_bytes` | Optional nonnegative integer. Omit for unlimited storage. | At startup, limits total encoded WebSocket block bytes in the instance's FlowStore. Zero blocks all new writes. A block that would exceed the limit is rejected in full. Existing records remain readable. SQLite overhead, journals and HTTP records are excluded. This setting alone does not enable recording. |
| `capture.preview_text_chars`, `capture.compress_bodies`, `capture.queue_max` | Integer/Boolean/integer; `8192`, `true`, `500` | Former flow-store tuning and `SAFEYOLO_FLOW_QUEUE_MAX`; body preview/storage and recorder queue. |
| `trace.ttl_s`, `trace.global_max`, `trace.per_agent_max` | Integers; `300`, `1000`, `200` | Former trace environment inputs; existing TraceStore retention and capacity. |
| `trace.steps_max`, `trace.details_max_bytes` | Integers; `128`, `4096` | Former trace environment inputs; existing TraceStore step/detail bounds. |
| `audit.queue_max`, `audit.max_bytes`, `audit.backups` | Integers; `10000`, `50000000`, `5` | Former audit environment inputs; existing audit queue/rotation. `max_bytes` replaces the MB-valued environment input. Existing owner handling of zero/negative limits remains. |
| `audit.log_request_start` | Boolean; `false` | Sync each ordinary HTTP request-start record before forwarding. A failed write, sync, admission or receipt prevents forwarding. This explicit mode retains request starts for quiet hosts and enables verbose response records. Start records contain no body and report body size as unknown. The default uses asynchronous consolidated completion records and keeps security, failure and stall events. Restart the proxy to activate a change. |
| `agent_launcher.default`, `agent_launcher.tmux_session` | Optional string/string; absent, `safeyolo` | Former config.yaml readers; host lifecycle now reads the same TOML loader. An explicit agent launcher wins, then the host default, then the existing built-in selection. #817 owns installed host launch preparation and root/asset binding. |
| `command_centre.enabled`, `command_centre.events_port` | Boolean/integer; `false`, `9091` | Former Command Centre inputs/environment; Admin preparation and authenticated event listener. Fresh init creates `data/instance_id`. |
| `command_centre.share`, `command_centre.tailnet_admin_port`, `command_centre.tailnet_events_port` | String/integers; `local`, `9443`, `9444` | Former Command Centre inputs; existing Tailnet publication. Share is `local` or `tailnet`; the Tailnet ports must be nonzero and distinct. #817 owns the complete operator sharing workflow. |
| `desktop.size`, `desktop.present_host_port` | String/integer; `auto`, `0` | Host lifecycle and desktop presentation consume the geometry and port settings. Port `0` selects a separate available port per presentation. A nonzero port shares a loopback listener and routes explicitly opened local presentations by `<agent>.localhost`. See [SSH preview setup](CONFIGURATION.md#preview-through-one-ssh-forward). `agent present NAME` and Commander use the same presentation owner. Tailscale sharing keeps its per-agent transport. #817's physical installed result retains its recorded revision; final package applicability remains with #822. The Python presentation is removed. |
| `web.host`, `web.port`, `web.tailnet_enabled`, `web.tailnet_port` | String/integer/Boolean/integer; `127.0.0.1`, `8081`, `false`, `443` | Former `proxy.web_*` inputs. The new loader preserves their values; #817 owns web/share startup and helpers. |

`reload_id` is a string used by the existing host listener writer to correlate
an accepted reload. It is generated state, not a second policy input. The writer
preserves TOML settings when changing listeners. #817 retains responsibility
for installed host lifecycle and helper provisioning.

Sandbox service inputs remain in their existing concrete owners: host-to-service
bindings in `policy.toml`, service definitions with route methods/paths, and agent
identity/runtime metadata. The proxy selects the provider agent from the shared
gateway snapshot and the guest port from the requested destination, then calls
`provider_stream::open`. There is no additional sandbox-service settings table.
#818 owns guest lifecycle/port access; #819 owns service delivery. #816 checks
binding/constraint/risk compilation and scope, without claiming those outcomes.

On Linux, an unsuccessful provider connection records a bounded reason in the
proxy process log with the request ID. The reason distinguishes a runtime that
is not ready, unavailable namespace control or failed recovery, a runsc command,
state or forwarding failure, a refused guest port, and a transport timeout.
Use `safeyolo agent status NAME` or `safeyolo agent diagnostics NAME` to inspect
the named provider. The client still receives HTTP 502 with the generic
`Proxy request failed` error. Provider diagnostics do not include guest or tool
standard error output.

For managed VZ agents, the `[vm_incidents]` table selects these bounded defaults:

```toml
[vm_incidents]
context_bytes = 1048576
incident_bytes = 4194304
retain_count = 8
retain_seconds = 604800
retain_bytes = 67108864
probe_seconds = 10
progress_timeout_seconds = 30
capture_seconds = 5
```

`context_bytes` bounds each run's rolling console. `incident_bytes` bounds each
incident's separately retained first-fault console, including preceding context.
`retain_count`, `retain_seconds` and `retain_bytes` apply separately to retained
incidents and ordinary run context. The current run and collecting incident stay
protected while the helper uses them. The helper checks retention on start,
after incident capture and once per minute. Its bounded last-expiry receipt
identifies the most recent removal. Source gaps and truncated bytes remain visible
in retained observations.

The host submits a pathname-lookup probe every `probe_seconds` after a completed
response. An unresolved probe stops further submissions. After
`progress_timeout_seconds`, the helper reports inferred loss of progress without
claiming that the guest command terminated. `capture_seconds` bounds supplemental
collection after detection. Missing sources produce a partial incident.

Limits must be positive. `incident_bytes` must cover `context_bytes`.
`retain_bytes` must cover one incident plus 2 MiB for bounded structured evidence.
Idle operation writes console and kernel-ring files only when their content
changes. Progress observations and a small host status remain periodic. These
settings do not select recovery, symbols, all-CPU backtraces or vmcore capture.
See [retained VZ incidents](agent-debugging.md#read-retained-vz-incidents).

## Named policy controls

The following fields replace the effective detector settings. They use the shared
policy compiler and existing detector implementations. Explicit fields override
these defaults. `policy show` identifies each control field's source, including
nested credential settings. `/config`, `/trace`, `/stats`, audit envelopes
and runtime diagnostics use control names. The Agent API `/config` returns the
existing sensor rules and named controls; operator service bindings and agent
settings remain in `policy show`. Raw context and evidence values are preserved.

| New policy.toml key | Type and default | Starting input and consumer |
| --- | --- | --- |
| `controls.network.enabled`, `action`, `homoglyph` | Boolean/action/Boolean; `true`, `block`, `true` | Network enabled/mode/flags; existing NetworkGuard. `action` is `block` or `warn`. |
| `controls.credentials.enabled`, `action` | Boolean/action; `true`, `block` | Credential enabled/mode/flags; existing CredentialGuard. Network permission remains separate. |
| `controls.credentials.detection_level` | String; `standard` | Existing detection level; CredentialGuard recognizes `standard` and `paranoid`. |
| `controls.credentials.standard_auth_headers` | String array; authorization, x-api-key, api-key, x-auth-token, apikey, x-goog-api-key | Existing detector header names; CredentialGuard header detection. |
| `controls.credentials.use_default_credential_rules` | Boolean; `true` | Existing detector input; CredentialGuard default rules. |
| `controls.credentials.safe_headers.safe_patterns` | String array; `[]` | Existing effective safe-pattern input; CredentialGuard exclusions. |
| `controls.credentials.entropy.min_length`, `min_charset_diversity`, `min_shannon_entropy` | Numbers; `20`, `0.5`, `3.5` | Existing entropy tuning; CredentialGuard heuristic. |
| `controls.patterns.enabled`, `builtin_sets` | Boolean/string array; `true`, `[]` | Existing scanner tuning; shared Scanner compilation. The empty builtin default preserves the accepted fresh foundation. Select `secrets` explicitly to enable that existing set. |
| `controls.patterns.request`, `response`, `websocket_request`, `websocket_response` | Actions; all `block` | Existing inspection flags; independent directional scanner enforcement. |
| `controls.test_context.action`, `inject_declared`, `declared_ttl`, `target_hosts` | Action/Boolean/positive integer/string array; `block`, `false`, `900`, `[]` | Existing context enforcement, declaration and target inputs; shared context owner. Target matching updates with the policy hash. |
| `controls.circuits.enabled`, `failure_threshold`, `success_threshold`, `half_open_max_requests` | Boolean/integers; `true`, `5`, `2`, `3` | Existing circuit enabled/tuning inputs; shared circuit owner. |
| `controls.circuits.timeout_seconds`, `max_timeout_seconds`, `streak_decay_seconds` | Numbers; `60`, `3600`, `3600` | Existing circuit timing inputs; shared circuit owner. |
| `controls.circuits.use_exponential_backoff`, `backoff_multiplier`, `jitter_factor` | Boolean/numbers; `true`, `2`, `0.3` | Existing circuit recovery tuning; shared circuit owner. |
| `controls.circuits.excluded_domains` | String array; `[]` | Existing extra circuit exclusions. Built-in local/probe exclusions remain in the circuit owner. |
| `logging.quiet_hosts.hosts`, `logging.quiet_hosts.paths` | String array/map of string arrays; `[]`, `{}` | Existing effective request-logger quiet rules; the existing logger suppresses matching traffic records. Security audit remains independent. |

For `Authorization` selected by `standard_auth_headers` and not excluded by
`safe_headers`, every supported nonempty `Bearer` value enters credential
policy. A bearer that matches no known rule uses `unknown_secret`, regardless
of the entropy thresholds or detection level. With default block mode and no
approval, short, repetitive and placeholder bearer values also prompt or deny.
These checks use the existing fingerprint, destination policy and approval
path. Detection does not establish a token's issuer or grant permission.

Host/agent `exceptions` use `network`, `credentials`, `patterns`, `circuits`, or
`streaming`, compiled into the existing precedence rules. Named list references
use a local filename or `{ feed = "SOURCE" }` in `[lists]`, with `$name` in
`[hosts]`. [Maintained policy lists](policy-feeds.md) explains host-side setup,
automatic refresh, snapshot status and stale/unavailable behavior. Advanced `[[permissions]]`,
`[[scan_patterns]]`, service bindings, contract bindings and `[[risk]]` retain
the shared evaluator and parser. Host expiry uses `expires`, evaluated at policy
load/reload. Context never supplies trusted identity or capture authority.

## Resource diagnostic settings

Set these fields in `[resource_diagnostics]` in the selected instance's
`config.toml`. The running proxy uses accepted configuration reloads. The
resource report shows its effective thresholds. These are diagnostic
significance thresholds, not execution quotas or retention changes.

| Field | Default | Meaning |
| --- | --- | --- |
| `rss_growth_bytes` | `268435456` | Proxy RSS growth above the first observed baseline. |
| `queue_bytes` | `8388608` | Capture/audit queued owned-byte estimate and Coord's separate durable pending payload bytes. Coord storage is not a RAM attribution. |
| `nats_pending_bytes` | `8388608` | Pending bytes in the observed broker client page; omitted clients remain unknown. |
| `storage_free_bytes` | `536870912` | Low available storage on the instance data filesystem. |
| `cpu_percent_one_core` | `90` | Sustained proxy CPU use, as a percentage of one core. |
| `memory_percent` | `90` | Visible container memory use relative to a known limit, or visible host use computed from available memory when that limit is unavailable. These views are not added together. |
| `sustain_seconds` | `30` | Minimum observed duration before pressure/backlog/source-failure entry. Drop/slow-consumer counter increases enter immediately. |
| `recovery_seconds` | `30` | Minimum observed duration below the recovery threshold. A gap restarts this duration. |
| `cooldown_seconds` | `300` | Minimum interval between continuing-incident summaries, with a five-second minimum. Escalation and recovery bypass this cooldown. |

A zero byte or percentage threshold disables its condition. Recovery uses 80 percent of
the entry measurement; low-storage recovery needs 120 percent of the configured
free-space threshold. Escalation requires at least a further 50 percent of the
last reported value or entry threshold, with a one-unit minimum. Continuing
summaries retain incident duration, observed peak and suppressed observations.
Stable high use does not emit one event per sample.

Cheap observations run every five seconds and retain at most 120 samples in
memory. Resource reporting scans at most 20000 retained flow rows and 20000
WebSocket messages and returns the largest 128 contributor groups. A partial scan is labelled and its totals
are lower bounds. Deep equality checks examine at most 4096 HTTP references
and 64 MiB of reference lengths. These bounds do not delete retained traffic.
Read cost and the recent history's estimated owned storage are included in
structured output. Current capacity/queue peaks and sampled history have
different measurement boundaries.

Linux process evidence uses procfs, including available private/shared, swap,
CPU, descriptor and input/output fields. Visible host/container memory and
pressure observations are separate overlapping views. macOS uses native
libproc and Mach timebase information for residency, CPU, threads, footprint,
descriptors and input/output. Process private/shared residency and swap are
unavailable in the macOS sampler. Unreadable fields stay null. The report lists
uncovered owners, including NATS-client buffer occupancy and some protocol,
inspection and allocator overhead. No RSS residual is labelled proven
fragmentation or reclaimable memory.

## Merged and removed inputs

| Starting input | Disposition |
| --- | --- |
| `modes`, network/credential/test-context/circuit enforcement flags and `inspection` | Merged into named `policy.toml` controls. Their old configuration keys are rejected. |
| `addons`, `required`, old per-host `bypass`/`addons`, old `global_budget` and old internal host aliases | Removed from fresh authoring; named validation errors identify the replaced key. Use `budget`, `rate`, `allow`, `unknown_creds` and `exceptions`. |
| `proxy.backend`, `proxy.rust_config`, `proxy.image`, `proxy.container_name`, old host `proxy.port` | Removed from the entry point. It selects installed Rust binaries and host-owned UDS listeners. The guest proxy port remains a guest/helper input owned by #818. |
| `version` in config.yaml, `notifications.method` | Removed: the existing consumers do not use these settings. Source/profile identity belongs to the installed binary. Policy metadata remains `version`/`description`. |
| Old `test.enabled` and sinkhole router/host/HTTP/HTTPS/CA settings | Removed from product configuration. Test harnesses own origins and fixture routing; upstream/CA settings remain above. |
| Credential `safe_headers.exact_names` and `safe_headers.patterns` | Removed from fresh settings: the starting guard does not consume these template entries. Its effective `safe_patterns` input remains above. |
| Request-logger enabled flag and flow-store policy enabled flag | Removed as ineffective former detector flags. Logging retains its existing reached-hook behavior; runtime `flow_store_enabled` owns recorder activation. |
| Generated native.json and legacy environment detector overrides | Removed from normal loading; typed TOML settings supply the existing runtime representation. Embedded development callers still own their internal JSON. |
| Python test-context command | Replaced by the installed formatter/writer and declaration commands. The Python parser remains only as test tooling; #822 owns final production-package removal. |
