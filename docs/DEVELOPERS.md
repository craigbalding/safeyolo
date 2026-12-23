# SafeYOLO Developer Guide

This guide is for developers who contribute to the host CLI, Rust proxy,
agent sandbox, and operator integrations.

Before changing agent attribution or sandbox lifecycle, read the current
[networking and listener-lifecycle reference](networking-vsock-uds.md#agent-identity-and-listener-updates)
and its [name, durable identity and run boundaries](networking-vsock-uds.md#names-durable-identity-and-sandbox-runs).

## Architecture Overview

The trusted host CLI starts the packaged Rust proxy and manages agent
sandboxes. Each sandbox has a per-agent Unix domain socket (UDS) to the proxy
and no direct external network interface. The Rust proxy owns policy,
credential inspection, the Agent and Admin APIs, traffic evidence, and the
read-only terminal inspector. The CLI reads and updates instance configuration,
uses the authenticated Admin API, and displays JSON Lines (JSONL) audit events.
The instance policy file stores durable configuration. Runtime authority comes
from the last successfully activated generation, together with required live
checks. Follow the [policy lifecycle contract](policy-lifecycle.md) when changing
policy detection, publication, expiry or authorization. Its transition guidance
identifies consumers that still need migration.

The [host execution contract](host-execution-contract.md) defines the shared
issuer/target protocol, versioned operation package and executable contract
witness. Native platform execution and gateway adoption remain separate from
contract validation.

## Repository Structure

- `proxy/src/` contains the Rust proxy and its policy, inspection, API, and
  traffic-view implementations.
- `proxy/src/bin/` contains the host CLI and guest Coord entry.
- `cli/src/safeyolo/` retains shell boot scripts, launchers, skills, services
  and policy templates assembled into bundles.
- `tests/reference/` contains Python protocol/storage references used only
  by repository fixtures. No Python package or CLI is installed.
- `tests/proxy_contracts/` contains Rust process/protocol contracts.
  The [native state continuity procedure](state-compatibility.md) covers
  restart and replacement.
- `tests/blackbox/` contains installed host and sandbox lane probes.
- `docs/proxy-parity.md` records migration discrepancies and disposition.

## Coord trust boundary

Envelope attribution is authoritative; message bodies are untrusted data, and
any SafeYOLO-owned UI that presents provenance must keep the two separate when
rendering. Both spoofing bugs found in the Stage-1 dogfood were in the display
layer with a correct envelope. See [coord-trust-boundary.md](coord-trust-boundary.md)
for the contract and the per-sink obligations (terminal, web, log export).

## Building Integrations

For live operator events, use the authenticated `/admin/events` WebSocket.
Recorded events come from the canonical JSONL audit log through one host reader.
Native `safeyolo watch` uses that stream and canonical APIs to show current
pending signals and approvals. Separate `operator_state` controls trigger a
refresh when shared host checks detect missed changes or unavailable state.
A refresh does not prove audit delivery or replay missing history. See the
[live operator event contract](operator-controls-627-evidence.md#live-operator-events)
for selection, attachment, reconnect and failure limits. Use retained JSONL
for forensic analysis. These operator clients do not need a broker connection.

### Option 1: Consume JSONL Events

On the host, use the account that owns the selected SafeYOLO instance. The
instance root defaults to `$HOME/.safeyolo`; `--instance-dir` or `SAFEYOLO_CONFIG_DIR`
selects another instance. Its `config.toml` sets `audit_log_path`, which defaults
to `logs/audit.jsonl` relative to that configuration file. Use that resolved path
when consuming records. `SAFEYOLO_LOGS_DIR` and the former XDG `safeyolo.jsonl`
location do not select the current audit destination. See
[configuration and audit storage](CONFIGURATION.md#directory-structure).

Current records use `schema_version: 2`, a record timestamp in `ts`, an `event`
name, `kind`, `severity`, `summary`, and an object in `details`. Optional envelope
fields include `event_id`, `request_id`, `agent`, `addon`/`control`, `decision`,
`host` and `approval`. The credential guard's decision event is
`security.credential_guard`: its `decision` and destination `host` are at the
envelope root. Detection fields such as `fingerprint`, `rule` and `reason_codes`
are in `details`; blocked and warning records also carry `details.reason`.
Not every record has a decision or a detected credential.

| Credential decision | Meaning at the guard |
|---------------------|----------------------|
| `allow` | Credential use was allowed; this does not prove upstream delivery. |
| `deny` | Credential use was denied. |
| `require_approval` | Credential use was blocked pending approval. |
| `budget_exceeded` | Credential use was blocked by a budget. |
| `warn` | The guard recorded a violation while permitting forwarding. |

Guard evaluation events such as `security.credential_guard.evaluated` carry
`details.outcome` and `details.evaluations`, without an envelope decision.
[The current audit contract](nsm-events.md#current-audit-contract) defines the
shared envelope and validation limits. Its
[scoped request decisions](nsm-events.md#scoped-request-decisions) and
[correlation rules](nsm-events.md#correlation-and-trusted-attribution) explain
instance/runtime/connection fields and host-owned run attribution. Other useful
families include `network.connection`, `traffic.flow`, `security.indicator`,
`security.network_guard`, `gateway.allow`/`gateway.deny`, operations and Admin
events. Consult those contracts and the relevant producer before selecting an
event; similarly named HTTP response fields are not audit envelopes. Service
grant lifetimes and success-only consumption follow the
[risk policy reference](service-gateway-v2-yaml-spec.md#policy-risk-appetite).

For a small integration, save the following Python 3 code as
`credential-blocks.py` in your host working directory. Set `AUDIT_LOG` to a
readable, complete retained JSONL file from the selected instance. For the
default destination, use `AUDIT_LOG="$HOME/.safeyolo/logs/audit.jsonl"`.
The example reads the selected file from the beginning and prints one
notification per retained blocked credential decision. It makes no approvals
or policy changes and does not print credential values.

```python
import json
import sys

with open(sys.argv[1], encoding="utf-8") as records:
    for line in records:
        event = json.loads(line)
        if event["schema_version"] != 2:
            raise ValueError("Expected current audit schema_version 2")
        if event["event"] != "security.credential_guard":
            continue
        decision = event["decision"]
        if decision in {"deny", "require_approval", "budget_exceeded"}:
            fingerprint = event["details"]["fingerprint"]
            print(f"Blocked ({decision}): {fingerprint} -> {event['host']}")
```

Run it under the same host account:

```sh
python3 credential-blocks.py "$AUDIT_LOG"
```

For a `security.credential_guard` record with `decision: "require_approval"`,
`details.fingerprint: "hmac:EXACT_REPORTED_FINGERPRINT"` and
`host: "api.example.com"`, the notification is:

```text
Blocked (require_approval): hmac:EXACT_REPORTED_FINGERPRINT -> api.example.com
```

This finite file reader does not follow rotation,
checkpoint, deduplicate or join traffic evidence. Invalid JSON, an unsupported
schema version or a missing field used by the example stops it with an error.
The example does not validate the complete envelope. Use `safeyolo logs` for the validated local
reader and [the operator pivots](operator-guide.md#follow-local-nsm-evidence)
for request/connection evidence. For live consumption, handle partial appended
lines and rotation explicitly.

The proxy emits events for reached decisions. Queue drops, retention, filtering,
unselected rotated files and write failures can leave evidence unavailable.
On file-write failure, the writer attempts stderr output; it does not replay
failed batches. A successful request does not prove complete audit history.
An allow or credential-injection event does not prove upstream or model receipt.

### Option 2: Use the Admin API

The Admin application programming interface (API) provides host runtime control
and status. Run the following examples only on the trusted host, under the
account that owns the running instance. Select the same root as the installed
CLI. Read the instance's `config.toml` for `admin_port` and
`admin_api_token_file`; relative token paths resolve beside that file. The
defaults are IPv4 loopback port 9090 and `data/admin_token`. With port zero,
read the actual `admin_port` from the configured readiness file (default
`data/ready.json`). Keep the Admin token on the host.

For the default installation, set these values in that host terminal. For
another instance, substitute its root, actual Admin URL and resolved token path
before running requests:

```sh
SAFEYOLO_ROOT="$HOME/.safeyolo"
ADMIN_URL="http://127.0.0.1:9090"
ADMIN_TOKEN_FILE="$SAFEYOLO_ROOT/data/admin_token"
```

Requests require the exact `Authorization: Bearer TOKEN` header, except for
`GET /health`. This read-only example supplies the token to curl on standard
input and returns current control/runtime counters as JSON:

```sh
printf 'Authorization: Bearer %s\n' "$(cat "$ADMIN_TOKEN_FILE")" |
  curl --fail-with-body --silent --show-error --header @- "$ADMIN_URL/stats"
```

The guest Agent API is a separate interface at
`http://_safeyolo.proxy.internal`, reached through the agent proxy path. It uses
the guest's `/app/agent_token` and listener-bound identity. That token grants no
host Admin authority. Do not copy the Admin token into a guest or use the guest
Agent API as an Admin route. CLI and Commander use the authenticated Admin API.

The following routes cover the integration examples; this is not an exhaustive
API inventory. Request and response bodies are JSON. For current named controls,
policy source is TOML carried as the JSON string `source`.

| Method | Path | Current effect or response |
|--------|------|----------------------------|
| GET | `/health` | Returns `{"status":"ok"}` without authentication; it does not prove agent readiness. |
| GET | `/stats` | Reads control and runtime counters. |
| GET | `/admin/policy/baseline` | Reads effective policy and saved/active status, including `saved_matches_active`. |
| POST | `/admin/policy/validate` | Validates `{"source":"TOML text"}` without saving or activating it. Valid input returns `{"valid":true}`; invalid policy returns HTTP 400 with `valid: false` and `error`. |
| PUT | `/admin/policy/baseline` | Applies `{"source":"TOML text"}` through the saved/live transaction; success reports `status: "active"`. |
| POST | `/admin/policy/baseline/approve` | Adds and activates a destination/fingerprint credential permission. |

The route implementation is [admin_api.rs](../proxy/src/admin_api.rs).
It also owns budget reporting/reset and registered task-policy routes; task
registration and activation are distinct operations. Prefer the installed
[policy check/show/apply workflow](installation.md#check-show-and-apply),
[credential/service commands](credentials.md) and
[operator guide](operator-guide.md) for ordinary operations. The retired Python
`safeyolo.api` client is not shipped. Addon-mode authoring is not supported;
named controls and exceptions use policy apply.

Full policy apply replaces the saved source and may normalise referenced list
paths. It need not preserve comments, layout or human-authored formatting.
Preserve the current agent identities, grants and settings in any replacement.
The existing transaction restores the previous saved source if activation fails
and retains the previous live generation. Check saved/active state after an
error rather than assuming a failed HTTP request made no change. The policy
workflow explains mismatch and repair states.

For credential approval automation, first inspect the actual pending request
and decide whether its fingerprint may be used at its reported destination.
Set `APPROVAL_JSON` to a host file containing those exact values, never the raw
credential. The following JSON illustrates that file's format; replace both
example values before submitting it:

```json
{
  "destination": "api.openai.com",
  "cred_id": "hmac:EXACT_REPORTED_FINGERPRINT",
  "tier": "explicit"
}
```

This operation persists a credential permission in the selected instance's
policy and activates it. It grants neither a service capability nor a risky-route
approval. Those remain separate operator decisions described in
[authorization, binding and risk approval](credentials.md#authorization-binding-and-risk-approval).

```sh
printf 'Authorization: Bearer %s\n' "$(cat "$ADMIN_TOKEN_FILE")" |
  curl --fail-with-body --silent --show-error \
    --header @- --header 'Content-Type: application/json' \
    --data-binary "@$APPROVAL_JSON" "$ADMIN_URL/admin/policy/baseline/approve"
```

Success returns `status: "added"`, the destination, credential ID, tier and
permission count. Read policy state back before retrying agent traffic. As with
policy apply, inspect state after an uncertain response before repeating a
mutation.

## Development Setup

For fresh host installation and prepared guest inputs, use the
[installation reference](../cli/README.md#installation).

The [contract notes](../tests/proxy_contracts/CONTRACT.md) retain historical
migration receipts. They do not prescribe a current comparator or PR gate.

For Rust contract development, run these commands from the repository root
on Linux or macOS with uv and Rust 1.94.0 selected. The tests
start isolated Rust processes and local fixtures; they do not use the
operator's configured instance or require mitmproxy:

```sh
uv sync --frozen --group dev
cargo build --locked --manifest-path proxy/Cargo.toml
SAFEYOLO_RUST_PROXY="$PWD/proxy/target/debug/safeyolo-proxy" \
  uv run --frozen pytest -q tests/proxy_contracts --proxy-backend rust
```

Select a relevant module for a normal change. The full Rust Linux/macOS
family runs overnight, once per platform. Normal PRs use quick checks and add
relevant platform tests for platform-specific changes; they do not require a
full suite or a product installation. Installed guest compositions use the
[blackbox runners](../tests/blackbox/README.md).

### Rust proxy development

The `proxy/coord` package builds `safeyolo-coord`. Its implementation and
private tests are in `proxy/coord-client`. The proxy keeps host launch,
policy enforcement and operator credentials. Test the client library with
`scripts/cargo_with_space.sh test --locked --manifest-path proxy/Cargo.toml -p safeyolo-coord-client --lib`.
This command does not compile proxy integration targets or executables.
The client uses the audit crate's sanitizer and state locks without its event
writer. It also uses the inspection crate's zeroizing secret type without the
content decoders. It uses shared command help and JSON output with the operator
CLI's `operator-output` feature disabled. The human renderer is not compiled
into standalone Coord. The proxy enables audit events, content inspection and TOML
editing. The site tool uses the shared JSON and YAML parser without TOML editing.

For Coord wire and host supervision changes, build the matching executables:

```sh
scripts/cargo_with_space.sh build --release --locked --manifest-path proxy/Cargo.toml --bin safeyolo-coord --bin safeyolo --bin safeyolo-proxy
export SAFEYOLO_COORD_TEST_BINARY="$PWD/proxy/target/release/safeyolo-coord"
export SAFEYOLO_NATIVE_ARTIFACTS="$PWD/proxy/target/release"
uv run --frozen pytest -q cli/tests/test_coord_mcp_adapter.py tests/proxy_contracts/test_work_timeline.py
```

Use the pinned NATS executable through `SAFEYOLO_COORD_NATS_BINARY` when it is
already available. These Python journeys run the supplied native executables;
editing the journeys requires no Rust compilation. Retained Rust integration
tests also use `SAFEYOLO_COORD_TEST_BINARY` and check its source and profile.
Cargo compiles every binary in a package for an integration target. An explicit
`--test` filter alone does not isolate a production proxy build.

The runtime package owns in-process integration tests. Its explicit targets
are in `proxy/runtime/Cargo.toml`. Grouped targets use modules in
`proxy/component-tests/runtime/`; their source files and shared fixtures remain
in `proxy/tests/`. Self-spawning tests retain separate targets and exact names.
Executable and installed journeys remain with the root application package.
The root manifest registers those targets explicitly. Register new integration
tests with their package; the discovery check rejects an unregistered root file.

From the repository root in an ordinary developer checkout, use the pinned
Rust toolchain and the existing disk-space guard to run the HTTP group:

```sh
scripts/cargo_with_space.sh test --locked --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --test runtime_http
```

This command runs the grouped HTTP parser and transport cases without selecting
application binaries. The existing CI selector maps each verified test or
private fixture to its owning targets. Mixed changes select the union. Shared
fixtures and unknown ownership retain broader validation. CI checks the Cargo
artifact records and discovered test names before execution. The pinned NATS
TLS case keeps its explicit ignored-test run. Scheduled and release selections
retain the complete workspace tests and platform checks.

Ordinary pull-request (PR) pushes run the existing required checks. The native
workflow shows **Native validation awaits selection**. Opening a PR, pushing
another commit or marking it ready does not start a long native run.

Run the affected checks locally before selecting hosted native validation.
From a developer checkout with authenticated `gh` and Actions write access,
read the PR number and current head. Dispatch `proxy-rust.yml` on a repository
branch or tag at that exact commit. For example, for PR 123 on `feature/example`:

```sh
head=$(gh pr view 123 --json headRefOid --jq .headRefOid)
gh workflow run proxy-rust.yml --ref feature/example \
  -f pull_request=123 -f source_revision="$head"
```

The dispatch checks the current PR head before it runs the existing native
selectors. A stale selection fails with instructions to read and select the
current head. For a fork, a maintainer must first put the selected commit on a
branch or tag in this repository. Do not combine PR selection with package or
policy-only dispatch. Results stay bound to the selected commit. A later push
keeps its required checks and needs a new native selection. Existing proof
reuse still requires matching build, test and comparison inputs.

An isolated `proxy/src/policy/budgets.rs` or `evaluation.rs` edit selects the
policy component's private tests, builds only the production proxy, and runs
the Agent API and CONNECT budget contracts. It does not compile the proxy's
unit-test executable, Coord, the guest command or guest packages.
A policy component test edit runs only that component's tests. Budget API,
CONNECT and operator journey edits reuse a verified matching proxy when
available; that route invokes no Cargo. Shared scalar and resource matchers
retain the broader proxy qualification because schema and service callers
also use them. A Coord client edit runs
the client library tests and the matching wire journeys. Website content adds
its site check without changing the affected native route. Shared build inputs
and mixed native changes retain the wider selected checks. Unknown paths fail
selection through the existing required CI checks.
An operator renderer edit runs the operator CLI component tests and the public
CLI text, JSON and help process contracts on Linux and macOS. Those process
checks retain the host CLI link. They prepare no standalone Coord, guest command
or installed package. Shared component fixture or component-job edits also check
help without the human renderer. Native source paths must belong to a declared
program or input
route. An unknown path alone or mixed with a known edit fails before build
selection; it does not select full native CI.
The tested Ubuntu package-source setup in `guest-test-inputs.yml` runs the
existing package-source, workflow and artifact-receipt checks. The selector
compares both complete workflow definitions. Only the exact source-selection
change avoids native production; build, compiler, archive and artifact changes
retain the producer's wider checks. Artifact reuse still compares the full
producer recipe, including that setup. New or removed jobs and steps require
classification before execution.
Affected budget and direct MCP tests still run when shared code requires that
wider build. They use its matching executables. Coord changes also retain the
applicable macOS checks. Scheduled
and manual integration runs without PR selection keep the full contract coverage. A Linux guest
Coord build can use `scripts/build_guest_command.sh --coord-only`. Coord test-only
edits keep the host wire and supervision tests without preparing musl or building
guest Coord. Coord source and manifest edits retain that guest build. The guest
recipe and standalone macOS build select the Coord package explicitly, so unrelated
workspace default members do not enable extra features. Guest-command-only
consumers use `--guest-only`; the default still builds both guest executables for
installed packaging.

A default-branch push can reuse completed native PR validation per platform.
The complete comparison must pass selection. The final PR head and push must have
the same source tree. Reuse requires a same-repository merged PR and an exact
trusted workflow attempt. The original selector log supplies that attempt's event
base. The effective Git merge base and complete changed-file records must
establish the same check scope as the push.
For proof from an earlier PR head, reuse also verifies GitHub's commit-to-PR
association and unchanged inputs for the selected platform. General CI still
tests changes to proof controls. Each reused job must have passed every selected
witness. Only completed proof can be reused from an earlier head. If an Ubuntu or
macOS job at the final PR head started before merge, the job can finish after
merge. If the job is still running, a read-only result check queues behind it
through that platform's GitHub job concurrency group. The check verifies the
original attempt, job ID and start time. If the original has already passed when selection runs, reuse
needs no queued check. Each platform can use its own completed proof while the
other still runs. Missing, inaccessible, incomplete, failed or mismatched proof
keeps ordinary validation. Waiting for the original result can delay that
fallback. Reuse does not assign the PR artifacts a merge identity. Standalone executor archives,
scoped input producers and exact-merge package production keep their existing
selection and identity checks.

General CI uses the same equivalence checks for selected quick runner, workflow,
selector and evidence tests. The earlier `Test Addons (Python 3.12)` job must
complete every selected witness successfully before merge. Reuse skips their
preparation and execution. Focused CodeQL tests, the CodeQL scan, and scheduled
or manual full tests keep their existing selection.

A project reconciliation source edit runs the project and launch contracts
with the affected host CLI and proxy. Project test-only edits reuse verified
matching host binaries. Both routes reuse a matching host and guest Coord pair
for the source Factory fixture. When those inputs are unavailable, the job
builds the missing host inputs and guest Coord only. These routes prepare no
gVisor runtime, full guest command, host package or executor archive. Shared
and mixed changes retain the wider selected builds and affected project tests.

The shared classifier also recognizes the explicit ClusterFuzzLite build inputs
and direct `fuzz/*_fuzzer.py` targets. The existing fuzz workflows own their
runtime checks. Command Centre's listed Swift sources, tests and app assets
belong to `command-centre/macos/test.sh` and `build-app.sh` on macOS. The listed
`tests/nested-linux/` drivers retain their documented installed acceptance lanes.
General CI runs lint for these inputs without unrelated Rust production. This
selection does not establish their runtime qualification. Unlisted inputs still
fail selection, including unknown files inside these directories.

The installed CLI reads `config.toml` and `policy.toml` from its selected
root. It selects that root's binaries, helper assets and process records.
It does not generate `native.json`, select an old backend, install a wheel or
fall back to Python. Source `install.sh` and the unpacked bundle use the same
[installer](installation.md#install-and-start). Builds remain separate
from an operator's ordinary install/start journey.

### Published policy access for runtime consumers

Inside the proxy runtime, call `active_policy(&state)` to acquire the published
`Arc<Policy>`. The function releases the `RuntimeState` read lock before it returns. The policy retains its identity root
and shared budget state. An existing snapshot remains usable after publication;
acquire again at each existing authorization check after a wait or input/output
(I/O). Do not keep one snapshot for a worker's lifetime.

A saved edit does not change this view. The existing startup, preparation and
activation paths validate policy before publication. A rejected update retains
the last working policy, including permissions the invalid edit tried to remove.
The existing policy status and audit paths report saved differences and failures.
Runtime access does not read or compile the saved document.

For Coord principal lookup, use the listener name with the acquired policy:

```rust,ignore
let active = crate::active_policy(state)?;
let principal = active.evidence_agent_id(listener_name)
    .filter(|id| valid_agent_id(id))
    .ok_or(CoordError::Unavailable)?;
```

For `agent_api/coord/inventory.rs::room_state`, keep both `read_current` calls
and both `retain_active_grants` checks. The first call selects the provider
queries. The second call follows provider I/O and checks live membership,
advertisements, declarations and service grants again. In each call, acquire a
fresh active view. Resolve each current member ID with
`active.agent_name(member_id)`. This method excludes duplicate identities
without projecting all configured agents. Use `active.identity_root()` for
the owning root, and retain the existing live Coord instance check at that root.
Release the active view before provider I/O; do not retain a runtime guard or reuse the initial member
names in the final projection. These accessors expose no saved document.

For support target selection or lifecycle status, select typed host metadata
from the same policy used for authorization:

```rust,ignore
let active = crate::active_policy(state)?;
let agent = active.agent_metadata(target_name)?
    .filter(|agent| agent.id == target_id)
    .ok_or("active target identity unavailable")?;
```

`agent_metadata` returns the existing host `Agent` fields: name, durable ID,
launch settings, mounts and lifecycle settings. It excludes permission rules
and credential references. Metadata lookup rejects ambiguous identities and
uses the host configuration checks, including authored TOML field types.
Keep live run, peer trust, budget,
reservation and consumption checks at their current boundaries. After waiting
for a lifecycle lock, reacquire policy and metadata and reauthorize the selected
name and ID before execution. Offline host administration continues to use
`host_agents::list`; runtime consumers must not fall back to that saved-file path.

Scheduled jobs use `scheduled_jobs` from the published policy. Lifecycle polls
use `configured_agents`; per-agent checks use `agent_metadata`. Shared lifecycle
helpers take an explicit `PolicySource`: proxy decisions use `Active`, and
offline host configuration and setup use `Saved`. Reacquire active metadata and
completion authority after existing waits. Retained activation and cutoff
receipts, live run ownership, adopted job artifacts, occurrence identities and
duplicate checks remain separate. A mandatory cutoff uses the admitted run and
its captured limits, including after removal of its active definition.

Desktop previews keep the agent name, durable ID and run captured when they open.
Their target and renewal checks acquire current published metadata and check the
live run. Sandbox inspection resolves the published target before and after its
platform observation. Desktop settings and instance configuration still come
from `config.toml`; process and run records remain live operational evidence.
These reads do not refresh saved policy authority.

Gateway requests use the `gateway_grant_view` from the same `Runtime` as the
policy. The grant store prepares this immutable view during activation and
passes it through the existing publication callback. Rollback restores the
prior policy and grant view together. Store clones retain live session grants,
once reservations and success-only consumption. Request matching checks expiry
without reading, hashing, locking or compiling the saved policy file. Expired
metadata can remain saved; it grants no access at or after its deadline.

Store mutation callbacks retain the `PolicyActivation` distinction between a
candidate and rollback. A transaction that does not change the document cannot
publish unrelated saved grants. Process-local session changes remain live.
The existing runtime lock is released before provider I/O.

The #2096 consumer changes are integrated. Their focused checks cover their
named authorization boundaries. #2111 owns integrated platform qualification
and review of remaining direct and indirect source readers. These accessors
alone do not establish whole-process zero policy I/O or installed behavior.

### Focused inspection, terminal and maintained-feed checks

From the repository root, use Rust 1.94.0 and the compatible debug target.
The inspection crate owns scanning, lossless header text, secret ownership,
HTTP decoding, pinned host-name presentation codecs, credential rule compilation,
header detection, fingerprints and temporary-buffer counters.
The operator CLI crate owns the
existing command-specification generator, terminal input and rendering interface.
The operator-output crate owns the human views. The installed `safeyolo`
executable selects those views; the proxy runtime library does not depend on
them. Its table-layout, sanitization and timestamp checks use the production renderer.
It also owns help resolution. CLI-only help and renderer edits use the component
and public CLI process checks. Operator entry points in `proxy/src/bin/safeyolo.rs`
and `proxy/src/bin/safeyolo/` use the public CLI process checks. Those command
sources do not enter the runtime build or definition fingerprint. A CLI-only edit
retains the qualified policy-only proxy input. Runtime source and embedded data
edits still invalidate both. Combined CLI/proxy artifacts retain CLI source checks.
The root package enables `operator-output` by
default, and the CLI target requires it. The policy-proxy producer uses
`--bin safeyolo-proxy --no-default-features`; its qualified artifact excludes
renderer inputs. Combined CLI/proxy artifacts retain those inputs and default features.
The host binaries supply their commit IDs to the runtime at startup. The runtime
and host-executor libraries do not compile a commit ID, so a presentation commit
can reuse them while the selected executable reports its current source.
Their private
tests run without compiling the proxy unit-test executable:

```sh
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 scripts/cargo_with_space.sh test --locked --manifest-path proxy/src/inspection/Cargo.toml
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 scripts/cargo_with_space.sh test --locked --manifest-path proxy/src/operator_cli/Cargo.toml
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 scripts/cargo_with_space.sh test --locked --manifest-path proxy/operator-output/Cargo.toml
```

Host-name codec checks run in the inspection crate. The retained `host_names`
integration target checks the decoded value against the proxy-owned network guard.
Credential detection checks also run in the inspection crate. The retained
`credential_guard` target checks policy ordering, budgets, configuration publication,
shared counters and refusal evidence. Subscription authority stays in the proxy.
Both crates participate in normal workspace discovery. Transport, policy,
identity, privileged runtime and lifecycle checks retain their proxy owners.
The command paths in `proxy/operator-cli.json` drive terminal help and the
HTML emitted by `safeyolo cli reference`. Put the purpose, options and example
on the command record. Use Details for the selected action’s prerequisites,
effects and recovery steps. Put instructions for other actions on those
actions’ records. Parent help lists public child paths. A bare group shows
help when it has no command record of its own.

The Pages and Dispatch publication workflows build `safeyolo-site` with
`tools/site/Cargo.toml` and its own locked dependencies. The tool shares its
`proxy/src/dispatch/site_tool.rs` entry point with the Dispatch component's site
binary. It shares the Dispatch validator, strict JSON and YAML decoder, and CLI
reference renderer with the full CLI. It does not link the proxy, Coord or guest
runtime. Normal product builds retain the inspection and operator-output
components' default features and tests. The workflows select changes to the site, tool,
command specification, site lockfile and relevant component source. Update the
site lockfile when changing a dependency selected by the site tool.
The site assembly step takes the generated reference HTML as its second
argument and adds the site layout at `/cli/`. After Jekyll renders the site, the build runs
`python3 scripts/site_reference.py agent-text ./_site` to generate Markdown page copies with
Pandoc. The same step builds short `llms.txt` indexes at the root and in
`how-it-works/` and `journey/`. Edit the command contract or website page to
change either version.
Python oracle checks retain their explicit environment requirements and ignored
status.

For maintained-feed or approval caller edits, supply matching native CLI/proxy
executables through `SAFEYOLO_NATIVE_CLI` and `SAFEYOLO_NATIVE_PROXY_BINARY`.
The existing fixture verifies source/profile identities. These commands invoke
no Cargo:

```sh
uv run --frozen pytest -q tests/proxy_contracts/test_native_policy_feeds.py
uv run --frozen pytest -q tests/proxy_contracts/test_native_desktop_approvals.py
```

Feed contracts retain refresh, restart, rollback, failure, interrupted acquisition
and selected policy-directory assertions. The captured-policy assessment remains
in `proxy/tests/native_policy_feeds.rs` because it checks the private snapshot.
Approval contracts retain process and namespace ownership, request history,
untrusted detail, rejection, expiry and interrupted-decision assertions. They
require Linux with the existing subordinate-ID namespace fixture; they do not
prove graphical presentation or installed guests. The ordinary installed-policy
and approval CI steps consume these Python contracts and matching built binaries.

### Focused Python-compatible JSON checks

The proxy and CLI share the production formatter and strict byte decoder in
`proxy/python-json`. From the repository root, use the existing frozen Python
test environment and a compatible Cargo target:

```sh
SAFEYOLO_POLICY_PYTHON="$PWD/.venv/bin/python" \
  SAFEYOLO_CARGO_SPACE_POLL_SECONDS=1 \
  scripts/cargo_with_space.sh test --locked --manifest-path proxy/python-json/Cargo.toml
```

This command runs the component tests, including the live Python byte and
numeric oracles. It does not compile the proxy's unit-test executable.
The component also belongs to the proxy workspace's default test selection.
After a production edit, check the shipping callers separately:

```sh
SAFEYOLO_CARGO_SPACE_POLL_SECONDS=1 \
  scripts/cargo_with_space.sh check --locked --manifest-path proxy/Cargo.toml --bins
```

### Focused policy and budget checks

The `safeyolo-policy` crate owns rule matching, addon precedence and the shared
budget counters. Its rules and counters remain private. The proxy composes
policy loading, managed feeds, service routes and delegated run authority.
From the repository root, use Rust 1.94.0 and a compatible Cargo target:

```sh
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
  scripts/cargo_with_space.sh test --locked --manifest-path proxy/src/policy/Cargo.toml
```

After a production edit, build the composed proxy and run the existing wire
contracts. The following commands use a development binary. Set
`CARGO_TARGET_DIR` to the compatible target before the build:

```sh
CARGO_PROFILE_DEV_DEBUG=0 \
  scripts/cargo_with_space.sh build --locked --manifest-path proxy/Cargo.toml --bin safeyolo-proxy
SAFEYOLO_RUST_PROXY="$CARGO_TARGET_DIR/debug/safeyolo-proxy" \
  uv run --frozen pytest -q tests/proxy_contracts/test_agent_api_budgets.py \
    tests/proxy_contracts/test_connect_budgets.py tests/proxy_contracts/test_operator_budgets.py
```

For a journey-only edit, run the second command with the existing matching
proxy. No Rust build is needed. The retained Rust policy and budget integration
targets cover the loader's canonical schema, task composition and state reuse.
Shared interface changes retain their affected caller checks.

### Focused audit, circuit, archive and boot checks

The production component crates own their private unit tests. Run only the
changed component during development. For example, from the repository root:

```sh
scripts/cargo_with_space.sh test --locked --manifest-path proxy/src/audit/Cargo.toml
scripts/cargo_with_space.sh test --locked --manifest-path proxy/Cargo.toml \
  -p safeyolo-circuits -p safeyolo-guest-archive -p safeyolo-boot
scripts/cargo_with_space.sh test --locked --manifest-path proxy/Cargo.toml \
  -p safeyolo-flow-store -p safeyolo-request-trace
```

These commands do not compile the proxy unit-test executable. Pure test files
live in `proxy/component-tests`, outside the production definition hash paths.
The files remain private modules selected by `cfg(test)` in their owning crate.
The flow-store crate owns SQLite recording, queries, retained-body decoding,
tags and diffs. The request-trace crate owns in-memory trace storage and its
retention rules. Their focused commands compile neither the proxy library
nor unrelated proxy test executables. The proxy uses these same production
crates. Transport identity and API authorization stay with their callers.
For changes to these two storage components, the storage job runs the component
tests. Implementation changes also run private flow, trace API and NetworkGuard
caller tests. The retained-flow journey is a Python process contract. Select a
matching production proxy with `SAFEYOLO_RUST_PROXY`, then run:

```sh
uv run --frozen pytest -q tests/proxy_contracts/test_native_flow_lookup.py
```

This command compiles no Rust. A change to this Python test reuses a qualified
source-matched proxy. If no matching input exists, the job builds only the proxy.
It records that input on the default branch for later reuse. Private component
test changes do not build API or process callers. Shared changes run the affected
storage checks in the existing Ubuntu job instead of a second storage job.
Neither storage path prepares an unrelated guest, Coord executable or runtime
package. The policy, Coord and storage
jobs cache only their proxy workspace outputs, with a separate cache key for
each job. Other native changes keep the wider selection.
Overnight checks keep the full workspace selection.
Storage component checks use the development profile without debug information.
Private runtime tests use the existing release dependencies with code generation
lowered only for that test harness. Process contracts consume a production proxy.
Release qualification remains in the existing integration jobs.

The runtime crate owns the private native configuration and composite boot
cases. One unit-test executable runs both groups:

```sh
scripts/cargo_with_space.sh test --release --locked \
  --config profile.release.package.safeyolo-proxy-runtime.opt-level=0 \
  --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib -- \
  native_configuration_tests host_commands::boot_tests
```

This command lowers code generation only for the private runtime tests.
Executable contracts use matching production CLI and proxy binaries.

OCI acquisition through the registry and installed CLI uses the existing
Python fixture on Linux, with zstd and its existing namespace authorization
(sudo by default). Build the matching CLI once, then run either case
without compiling Rust again:

```sh
scripts/cargo_with_space.sh build --locked --manifest-path proxy/Cargo.toml --bin safeyolo
SAFEYOLO_NATIVE_CLI="$PWD/proxy/target/debug/safeyolo" \
  uv run --frozen pytest -q tests/test_guest_acquisition.py \
  -k 'acquisition_installs_backend_inputs_and_reuses_selected_digests or partial_and_corrupt_pulls_do_not_publish_blobs_or_trees'
```

The ordinary Ubuntu workflow selects these component and integration targets
and the registry fixture. Clippy and the distinct integration and standalone
lanes retain their existing checks. The optional installed-share witness is
prepared only for a consumer that requests that Rust witness explicitly.

### Cargo disk-space guard and target retirement

Use `scripts/cargo_with_space.sh` for factory Rust builds and tests on shared
hosts. It reserves 20 GiB by default on the filesystem containing
`CARGO_TARGET_DIR` (or `./target`) and
checks again every 15 seconds while Cargo runs. It refuses a new build below
that reserve. If a running command crosses the reserve, it finishes that command
then exits 75 so callers do not dispatch another batch. Set
`SAFEYOLO_CARGO_HARD_STOP=1` only for an emergency stop of that wrapper's own
Cargo process group. Set `SAFEYOLO_CARGO_RESERVE_GIB` and
`SAFEYOLO_CARGO_SPACE_POLL_SECONDS` for a measured concurrent workload.

Reuse still-valid acceptance evidence for unchanged behavior. Check the changed
code and assumptions before selecting additional tests; retain independent
review of the exact candidate and any necessary correctness or security checks.
This reduces total delivery effort, including review and CI, rather than merely
reducing patch size.

Hosted Rust, retained CLI and installed blackbox jobs restore Rust dependency
caches after selecting the pinned toolchain. Jobs save these dependency caches
even when later checks fail, so correction rounds can reuse them.
The macOS PR and overnight checks let Cargo use the available CPUs. They enable
incremental compilation after the dependency cache action, which disables it.
The standalone executor jobs, Linux production, proxy-test and accounting builds,
and macOS PR and overnight checks use a separate native-output cache to retain
workspace and incremental outputs, including after test failures. Linux runtime
and component test lanes retain dependency caches and enable incremental
compilation within each job. They do not restore or save whole workspaces.
The overnight macOS job saves its workspace outputs only
after all test targets compile. A compilation timeout can leave a compiler
writing those files until the runner cleans up its processes. Executor jobs
enable incremental compilation after the dependency cache action. The Linux and
executor dependency caches also restore compiled dependencies when the workspace
cache is empty.
Before each workspace save, `scripts/prune_ci_cargo_cache.py` reports target
sizes and removes older completed incremental sessions. It keeps the newest
compiler session for each crate, including timestamp ties. It preserves sessions
with active compiler locks, unfinished sessions and unknown directory layouts.
The script uses the pinned compiler's encoded session timestamp instead of
directory modification times. Compiled dependencies, current workspace outputs
and test commands stay unchanged.
Each explicit workspace save runs before the dependency action's post-job
cleanup. The Linux and executor jobs thus retain workspace and incremental
outputs before that cleanup removes them.
The workspace cache's primary key separates jobs, architectures,
toolchains, manifests, lockfiles and workflow settings. Executor keys also
separate operating systems and target triples. Source revisions reuse one
immutable workspace entry while these build inputs stay compatible. This avoids
saving another complete target for each revision. Cargo checks the current
source and build stamp after every restore. A source change can therefore
recompile a crate even on an exact cache hit. The first compatible cache remains
the reuse point until its build inputs change or the cache expires.
Restore first selects matching build definitions, then falls back
to outputs from the same job, architecture and pinned compiler.
Cargo validates restored outputs and builds the checked-out candidate before
tests run. Production profiles and the Cargo disk-space guard still apply.
The executor jobs log the native C compiler and cache-tool versions. Linux
jobs also log the compiler, linker and C library package versions. After the
build, each executor job records hashes of the bundled C libraries. These
records help compare effective inputs across hosted and local builds.
Native CI jobs set the guard's existing completion/space poll interval to one
second. The default fifteen-second interval otherwise delays short warm Cargo
commands after Cargo has finished. The reserve and emergency-stop behavior stay
in place.
The Linux review build stages its CLI and immutable review records under
`RUNNER_TEMP`, outside the reusable Cargo target cache. Each run records its
own build and test without overwriting a restored record.
The full Rust lane uses the same implicit
host target as the production input producers for Clippy, tests and builds.
It retains the host target's Coord test runner. Production compilation, test
compilation and test execution have separate bounded steps. A successful
Clippy check does not supply the executable outputs needed by those steps.
Overnight test compilation prepares the library test, then binary tests and
host binaries selected by the version integration test. A separate step prepares
the agent API and native integration tests. The final compilation step keeps
the complete default target selection, including examples, and reuses those
outputs. macOS contract-test compilation and execution select package
optimization level 0 through the same command-specific Cargo override. These
tests do not measure optimization; the override keeps release dependencies warm.
Matching production executables come from the separate input producer. Linux
tests, dependencies and production builds keep their release settings.
Overnight installed consumers use the qualified producer executables in
`$RUNNER_TEMP/native-host-inputs`. Cargo tests cannot replace those bytes.
The focused Ubuntu diagnostics use the proxy from the preceding production
build to check its revision, production profile and source-line symbols.
They invoke no Cargo command and verify that the shipping executables stay
unchanged. Run `uv run --frozen python tests/test_rust_build_identity.py` for the
guest and Coord build-script identity cases and optimized panic backtrace. The
test compiles the build scripts and a small panic fixture directly with
`rustc`, independently of the proxy package. Both the focused Ubuntu diagnostics
and the full Linux/macOS Rust lane run it.
The dependency cache does not supply these workspace executables. Completed Cargo timing
reports are retained even when a later compilation step fails; an interrupted
compiler can leave no report for its unfinished command. The verbose job log
still identifies the targets started before interruption.
Linux library acquisition tests use the built CLI to validate imported rootfs
metadata inside the archive-coordinate namespace. Build `safeyolo` with the selected profile, then set
`SAFEYOLO_NATIVE_CLI` to its absolute path when running those tests. Both Rust
CI lanes supply this input.
The input producers and native checks share the existing quick-job dependency
cache namespace for each profile. The pinned cache action still separates
operating systems, architectures, Rust toolchains, flags and lockfile inputs.

Normal and isolated candidates use the same wrapper:

```sh
scripts/cargo_with_space.sh --manifest-path proxy/Cargo.toml test --locked
CARGO_TARGET_DIR=/path/to/candidate/proxy/target \
  scripts/cargo_with_space.sh --manifest-path proxy/Cargo.toml clippy --locked --all-targets -- -D warnings
```

For host-operation authority and semantics changes, run the focused integration
suite from the repository root with the pinned Rust toolchain and the target
and reserve settings for that host:

```sh
scripts/cargo_with_space.sh test --manifest-path proxy/Cargo.toml \
  --locked -p safeyolo-proxy-runtime --test runtime_host
```

This suite uses the public host-operation APIs and the shared Windows starter
fixture. Cargo builds the normal proxy library and binaries, but skips the
library test executable and unrelated test targets. The normal broader
`cargo test --manifest-path proxy/Cargo.toml --locked` command also discovers
this suite. Integration-target selection removes unrelated test compilation;
it does not guarantee a faster production-edit build.

For project manifest, reference and binding changes, the production resolver
and its private tests are in `proxy/project`. From the repository root, use:

```sh
scripts/cargo_with_space.sh test --manifest-path proxy/Cargo.toml --locked -p safeyolo-project
```

This command does not compile the proxy's unit-test executable. The normal
workspace defaults also discover these tests. The native loader adapters stay
with the policy, configuration, service and Factory owners. Their external
journeys use matching built CLI bytes through
`tests/proxy_contracts/test_native_project_cli.py`; set `SAFEYOLO_NATIVE_CLI`
and run that pytest file. Editing those journeys requires no Rust compilation.

For candidate-versus-mutant sensitivity tests, create one scratch source tree
at the exact candidate commit and reuse it for the complete batch. Reuse one
Cargo target for that batch. Do not recreate the full source tree or allocate a
target for each mutant. Bind the target to the stable scratch path on every
Cargo call:

```sh
export CARGO_TARGET_DIR=/path/to/review-mutant-target
export SAFEYOLO_CARGO_SOURCE_BATCH=issue-123-review-mutants
export SAFEYOLO_CARGO_SOURCE_ROOT=/path/to/stable-scratch
cd "$SAFEYOLO_CARGO_SOURCE_ROOT"
```

Build and hash the exact candidate first. Before each mutant, restore the
changed files, apply the mutation, and run `cargo clean -p` for every locally
changed package through the same wrapper. Build and hash the mutant, then
repeat. Finally restore the candidate, clean the changed packages, rebuild it,
and require its hash to match the first candidate build. Mutant hashes must be
distinct. The wrapper records the batch, canonical source path, and source
directory identity in the target. The wrapper refuses a target from another
source tree, including a replacement tree at the same scratch path. After
acceptance, keep the target if the next approved work can reuse it within that
source-batch binding. Retire it when it is no longer useful; keep the commands,
patches, hashes, and required executables as evidence.

The native CI workspace caches retain the proxy, guest command and Hyperlight
host adapter targets. Before saving, `scripts/cargo_cache_source_times.py`
records tracked file hashes and timestamps inside the target cache. After
restore, the helper restores timestamps only for identical contents. Changed
and new files get fresh timestamps. This prevents a fresh checkout from
invalidating unchanged local and vendored crates. Cargo still checks its
compiler, flags, dependencies and build-script inputs. A cache without the
timestamp record uses normal Cargo invalidation.

Reuse one target directory per active candidate through coding and reviewer
correction rounds. Keep the source location, toolchain, profile and target mode
consistent so Cargo can reuse valid build files. Give concurrent candidates
distinct target directories. Keep a warm target needed by the next approved work;
acceptance alone is not a reason to discard reusable compilation. Retire an
accepted target when it is no longer needed, with a receipt naming that exact commit:

```sh
scripts/retire_cargo_target.py \
  --target /path/to/candidate/proxy/target \
  --receipt /path/to/sol-integration-receipt.md \
  --commit CANDIDATE_SHA \
  --record /path/to/cargo-target-retirements.jsonl
```

The target may be outside the candidate checkout (for example,
`/workspace/target-623-parser`) when concurrent candidates use isolated Cargo
targets. Invoke the retirement helper from that candidate checkout; it uses
the helper's checkout for commit and lockfile provenance, and keeps the
receipt and JSONL record outside the target before removing it.

The retirement command refuses a live target, verifies the receipt names the
candidate commit, writes command-independent evidence (receipt/lockfile hashes,
toolchain, target size and top-level binary hashes), then removes only the Cargo
target. Receipt and JSONL record paths must remain outside the target. Live-owner
detection checks command/environment references as well as process cwd and open
descriptors. A rejected candidate keeps its target until it is repaired, superseded,
or explicitly retired with its receipt. Source, fixtures, patches and review
reports remain untouched.

### Retain production packages in CI

The shared `guest-test-inputs.yml` jobs check retained host and guest executable
artifacts before compilation. Reuse requires the exact source, platform, profile,
compiler, default features and build flags from `native-input.json`. The selected
scheduled or manual default-branch build job must have succeeded. For retained
production packages, the selected run and the original producer run must also
have completed successfully. Reused bytes keep their original receipt. An absent,
expired or incompatible input leaves the current-source build in place. Old raw
artifacts without this receipt also require a build. Damaged downloads or invalid
receipts fail the job. Consumer tests, terminal-input checks and complete package
assembly still run.

Linux input producers use Ubuntu 24.04 on both architectures. Complete Linux
packages acquire tmux and its private libraries on that same runner. The packager
derives the minimum glibc version from all shipped host executables and runtime
libraries, so a floating runner can raise the package's runtime requirement.

Use the `packages_only` input of `proxy-rust.yml` to produce complete host
bundles without the contract matrix. It calls the existing
`guest-test-inputs.yml` producer with production profile and package retention.
First check for reusable complete bundles at the required source, profile and
platform. Raw host or guest executable artifacts alone are not complete bundles.
The existing Cargo cache remains available to the producer.

From a machine with authenticated GitHub CLI (`gh`) and repository Actions write
access, select the full source SHA from the default branch (`master`):

```sh
package_source=$(gh api repos/craigbalding/safeyolo/commits/master --jq .sha)
gh workflow run proxy-rust.yml --repo craigbalding/safeyolo --ref master \
  -F packages_only=true -f source_revision="$package_source" \
  -f package_architecture=all
```

The request fails before compilation if the selected SHA differs from the
dispatched head or the workflow runs outside the default branch. If the branch
advances, select the intended new head before dispatching again.
`all` produces Linux AMD64, Linux ARM64 and macOS ARM64 packages. `amd64`
selects Linux AMD64 only; `arm64` selects Linux ARM64 and macOS ARM64 together.
The existing producer shares Linux ARM64 guest executables with the Mac build.

Successful producer jobs retain `nightly-host-<platform>-production` artifacts
for 30 days. Each artifact contains the archive, `SHA256SUMS` and `build.json`
with its source, platform, profile and producer identity. Check the selected
run and package identities before publication or installed tests. Manual package
runs retain these artifacts for review and recovery. The scheduled job publishes
the verified Linux AMD64, Linux ARM64 and macOS ARM64 archives for each new
source commit as one regular `host-COMMIT` release with a combined `SHA256SUMS`.
The publisher reuses the produced bytes and verifies the uploaded assets before
making the release Latest. This host publication leaves guest promotion to the
existing guest workflow. Scheduled runs and manual runs without
`packages_only=true` keep the full contract matrix.

### Disposable development instance

For an acceptance command, use `instance run --ephemeral`. Run it from the
acceptance script's working directory, as the host account that owns the
prepared guest assets. Build a matching candidate bundle first with the
[bundle build instructions](installation.md#build-a-bundle). In this example,
put that unpacked bundle at `$HOME/sy-candidate` and prepare
`./acceptance-test.sh`. Keep the candidate bundle available until cleanup
finishes; the runner selects its tools without copying the bundle.
The script uses `safeyolo` from PATH. It can change
the fresh configuration before calling `safeyolo start` or starting agents.
The runner initializes the instance; the script starts the services it needs.
The script runs as the host account. Agents that the script starts use the
normal sandbox boundary.

The command below reuses only the default installation's guest assets and
existing host prerequisites. It creates fresh configuration, credentials,
Coord state, logs, sockets and agent homes. Shared guest bytes are pinned by
SHA-256 before the script runs and checked before each guest boot. The guest
base stays read-only behind the existing private overlays. Reused assets
cannot become a writable workspace or extra mount. The source installation's
credentials, agent definitions and federation configuration are not copied.
Cross-instance Coord access still needs an explicit authorized federation path.
The runner removes its instance root after success, command failure or handled
SIGINT/SIGTERM. Keep test results outside that root if they must survive cleanup;
the script's working directory and external files are not removed.
Here, `default` means `$HOME/.safeyolo`. Use
`--reuse-guest-assets-from ROOT` for another installed asset source.
The default parent is `/var/tmp`; `--directory PARENT` selects another short,
disk-backed parent. Omit asset reuse for a command that needs no prepared guests.

```sh
safeyolo instance run --ephemeral --runtime "$HOME/sy-candidate" --reuse-guest-assets-from default -- ./acceptance-test.sh
```

The runner prints its private root to standard error. The command's exit
status is the script's exit status, including 130 for SIGINT and 143 for
SIGTERM. Socket paths that exceed the platform limit fail before
guest startup and name the path to shorten. Guest fingerprints check the
explicitly selected local bytes; they do not independently authenticate their
publisher.

If process ownership or shutdown cannot be verified, cleanup preserves the
root and reports its recovery command. Inspect the reported instance, correct
the specific ownership or configuration problem, then use
`safeyolo --instance-dir PATH instance cleanup` with that retained root. Cleanup refuses
to remove an instance whose runner is still live. SIGKILL and a host crash
cannot run cleanup; use the same retained-root command after recovery.

For a development instance that you want to retain between commands, install
the bundle into a fresh root as below.

Use the [bundle build and installation](installation.md#build-a-bundle)
from a clean committed checkout. Choose a fresh development root; leave the
operator's live instance intact. The bundle requires matching host and Linux
guest artifacts, private tmux runtime, and the signed helper on macOS. Prepared
platform images are required before a guest start. Internal JSON configuration
remains available to embedded tests; it is not the installed CLI's settings
format or a backend-selection adapter.

After installing into `$HOME/sy-development`, run from a host terminal:

```sh
"$HOME/sy-development/bin/safeyolo" --instance-dir "$HOME/sy-development" start
"$HOME/sy-development/bin/safeyolo" --instance-dir "$HOME/sy-development" status
"$HOME/sy-development/bin/safeyolo" --instance-dir "$HOME/sy-development" doctor
"$HOME/sy-development/bin/safeyolo" --instance-dir "$HOME/sy-development" stop
```

Start waits for readiness. Status and doctor use the owned process
record and distinguish process, endpoint, sandbox and command state. Startup
success does not prove a working guest or policy scenario. Stop shuts down the
proxy and its Coord runtime; stop each disposable agent separately.
For a fresh start, managed NATS and the proxy initialize concurrently. The
command waits for both starts to finish. A Coord failure is reported and does
not prevent proxy startup. With `SAFEYOLO_STARTUP_TIMINGS=1`, the proxy writes
`startup` JSON records to `logs/proxy.log`, with source, profile, monotonic stage and elapsed seconds,
and process CPU seconds for configuration, policy, credentials, flow recording,
inspection, TLS and readiness publication. Listener projection separates the
configuration read, reconciliation, writing, file sync and directory sync.
Unchanged listeners keep the existing configuration file and reload identifier.
Credential preparation separates grants, HMAC key loading and detector compilation.
Vault unlock is deferred to credential-consuming operations and does not delay
proxy readiness. Initialization and read-only credential commands create no store.
Launcher and NATS-start timings go to the command's standard error.
CPU time covers all threads in the emitting process and excludes its children.
Component timings are nested;
do not add their elapsed values to obtain total startup time.
Doctor also sends a traced request through every configured agent Unix-domain
socket. The reserved probe runs the normal request controls and terminates
locally without external network access. The `pipeline` result lists each
agent's control states and findings. Known disablement passes with its state
shown. Missing controls, execution errors, incomplete evidence or an unavailable
socket fail the check and make doctor exit with status 1. With no configured
agent listener, doctor warns that it could not test the request pipeline.
The Admin client reads the configured private token and the live readiness
port, including an automatically assigned port. Stale ownership or an
unavailable endpoint fails visibly. Token-file changes require a restart.

Service authorization and revocation use the current policy transaction:
the store and file locks precede the runtime lock; activation prepares the
candidate before publication. A failure restores saved bytes and the exact
prior live generation. See [credentials and services](credentials.md)
for service scope, credential approval, contract binding and risk grants.

### Live traffic inspection

Use the host executable to inspect an already prepared instance. Open
`inspect --factory NAME`, select Worker once, then read its state, traffic,
approvals and logs without selecting it again. `attach` delegates to the existing
host terminal owner and returns to that workflow. See
[operator and Helper commands](operator-guide.md) for the prerequisites,
direct commands and selected Helper preparation.

The Rust client reads the proxy's shared live HTTP and WebSocket view. It
includes ordinary requests without TestContext, pending requests, and terminal
responses or errors. Direct commands carry their own `--agent`, TestContext
selection and `--filter`. They do not change the shared viewer's scope or filter.
The operator API still supports its shared scope and filter endpoints for
callers that choose those operations. Neither selection changes forwarding
policy. Closing inspect leaves the proxy and retained view running.

Use `traffic show FLOW_ID`, `traffic body FLOW_ID request` or `response`,
`traffic websocket FLOW_ID`, and `traffic message FLOW_ID MESSAGE_INDEX` to
read the selected exchange. Body projections retain exact base64 bytes and add
UTF-8 text when available. JSON escapes terminal controls. Unavailable, empty,
truncated and failed reads retain their distinct metadata. The Rust client
does not format or decompress body previews; the existing exporter supplies
its supported text representations.

The authenticated HTTP body route accepts `preview_bytes=0..65536` for a bounded
response with `preview_size` and `truncated` fields. Omitting that parameter keeps
the full-body response. WebSocket message reads use 64 KiB pages; pass `--offset`
to reach subsequent retained bytes. Transcript rows show direction, type, size,
time and the reached inspection drop decision. That decision does not establish
delivery to the peer.

Select one retained flow and run `traffic export FLOW_ID FORMAT FILE --agent
NAME`. All seven formats remain available: `raw`, `raw_request`, `raw_response`,
`curl`, `httpie`, `har` and `zhar`. The destination belongs to the host running
the client. The proxy receives the flow ID, format and explicit selection. A
completed download replaces a single-flow destination. A failed download leaves
its previous contents unchanged. Replacement preserves an existing destination's
permissions and follows a final symbolic link to its target. It creates a new
file inode, so other hard links keep their previous content.

Raw export reconstructs HTTP messages from retained observations and available
body content. It does not reproduce original wire bytes. Combined `raw` output can
append retained WebSocket payloads with direction prefixes, including dropped
messages. That format does not record message type or drop status. Use the
WebSocket transcript for those facts. `curl` and `httpie` produce command text; export does
not execute it. If a format requires unavailable content or protocol facts,
the export reports a failure.
HAR writes a JSON archive for the selected flow. ZHAR compresses that archive
with zlib. The selected format determines the output; the file suffix does not.
The shared text decoder supports the codec families listed under
[selected-flow file export](proxy-parity.md#selected-flow-file-export).
Registered codecs without a native implementation report an unsupported
representation. Unknown charset labels follow the selected format's decoding
error behavior. Further display/export codec compatibility is deferred beyond
the first Rust release.
HTTP decoding and command formatting materialize complete decoded HTTP bodies
in memory. WebSocket export reads retained payloads in bounded chunks.

For example, select `--filter '~m GET'`, `--filter '~u example.com'`, or
`--filter '~b base_instruction'`. Combine predicates with explicit `&`, `|`, `!`
and parentheses, such as `~m POST & ~b base_instruction`. A bare regular
expression searches the URL. An explicit filter combines with that command's
selection. Invalid or unavailable filters report an error rather than empty
success. In an inspect session, a failed filter keeps the selected agent for
the next command. Existing shared-filter API callers
retain their previous filter on compilation failure.

The filter preserves the source parser's spacing rules. For a standalone
predicate without an operand, use a spaced group such as `(~q )` for flows
without a response or `(~websocket )` for WebSockets. The source wrapper rejects
bare `~q` and `~websocket`. An explicit combination such as `~q & ~m GET` works.

The Rust filter supports URL, method, status, request/response presence,
headers, content type, assets, metadata, HTTP/WebSocket body, HTTP/WebSocket type,
`~all` and error predicates. Body searches use complete retained HTTP content
after decoding and each retained WebSocket message separately, including dropped
messages. Searches are independent of terminal preview and page sizes. Body
predicates search only retained bytes. Header and body expressions search bytes;
URL and metadata expressions search text. Matching ignores case unless
`MITMPROXY_CASE_SENSITIVE_FILTERS=1` when the view is created; the asset predicate
keeps its source case-sensitive behavior.

Domain, peer-address, replay, mark, comment and non-HTTP protocol predicates
remain unimplemented. The private filter API reports unsupported predicates or
known regex incompatibilities with HTTP 501. Invalid expressions return 400;
evaluation failures return 500. Compilation and evaluation errors contain a
category, without the expression or captured content. Rust regex matching
has finite Python compatibility. Unavailable byte-pattern cases include
case-insensitive backreferences and advanced patterns containing non-ASCII byte
literals. This interface does not establish complete mitmproxy filter parity.

The live view is separate from the durable TestContext evidence store.
Configuration settings `flow_pruner_max` (default 5000 flows) and
`flow_pruner_max_body_bytes` (default 1 GiB) set positive retention targets.
The proxy evicts the oldest finished flows across all scopes. Open WebSockets
and active HTTP exchanges remain retained even above these targets. If retained
bodies still exceed the byte target, the proxy removes older nonempty messages
from open WebSockets in global timestamp order. It preserves each session's
latest message, even when that message alone exceeds the target. The transcript
reports how many messages have been trimmed from each session. Closed sessions
keep their remaining transcript until the whole flow is evicted. These targets
do not limit forwarded message size. Large messages share the relay's anonymous
file storage; inspecting a page does not load the whole message into memory.
Accepted reloads keep the view, scope and user filter, and apply updated targets.
Failed reloads leave the targets unchanged. Rust pruning occurs on observation,
exchange release or settings changes. Python uses its hook and interval schedule.

On GNU/Linux, the proxy asks glibc to release already-free heap pages every
30 seconds. A dedicated worker performs the allocator scan outside request
tasks and stops when its proxy owner is dropped. Reloads keep the same worker.
This does not change capture settings, evict traffic or release live allocations.
A trim can release no pages; live capture and fragmentation still consume memory.
If the worker cannot start, the proxy reports the failure and continues serving.
Other platforms retain their existing allocator behavior.

For HTTP, the inspector shows retained encoded body bytes, including a distinct
empty body. Streamed bodies, unavailable local response bodies, and bodies whose
capture failed are labelled unavailable. The view does not drain a stream to
make a body inspectable. A completed row and its end time describe the observed
response; a slower request body can remain pending until its parser completes.

HTTP flow JSON includes `request_completed`, `response_head_observed` and
`response_completed` as Unix timestamps in seconds. Each field stays `null`
until its boundary is observed. Later response metadata updates preserve the
first observed response-head time. A successful response transport can have a
completion timestamp even when its body is unavailable for inspection. The
exchange's `ended` field does not supply missing phase timestamps.

The optional `upstream` record identifies the opened upstream connection
separately from the ingress connection. It retains the direct peer's IP address
and port and the observed connection phases. Parent routes leave the origin
peer and TCP phases unavailable; parent connection facts do not stand in for
origin facts. Target TLS completion is retained only after its handshake succeeds.

WebSocket transcripts retain complete decompressed and unmasked text or binary
messages, including messages dropped by inspection. Ping, pong and close frames
are not transcript messages. The flow remains open until the session ends.
The inspector shows the session end time, direction, code and reason when
available. A code can describe a peer close or the relay's local close
decision. Transport failures have categorical errors; they do not invent
a peer reason. Cancellation marks the session incomplete. A message page can
report a storage error independently of forwarding. Terminal control bytes in
payloads and close reasons are escaped for display.
If Rust validation rejects an upstream 101 upgrade response, the HTTP view
keeps that observed response and shows the rejection error. No WebSocket
session is created for that response.

Further filter-language compatibility, flow editing, replay, interactive
interception, all-flow HAR archives and lifecycle behavior, flow-dump save/load,
HAR import and a web inspector are deferred beyond the first Rust release.

The Rust view excludes CONNECT, reserved internal hosts, and requests whose
destination cannot be parsed. URLs use the admitted scheme and authority with
the original path and query; headers retain the observed Host field. This is
not the Python view's `pretty_url` projection. Rust scope matching uses
case-insensitive literal metadata text with multiline anchors. The Python
filter lexer can change escaped punctuation and reject newlines; its optional
case-sensitive mode and Unicode regex folding also differ. Rust scope
updates validate before publication. Python can publish scope fields before
its generated filter fails. Rust pins also remain a separate AND condition
when a user expression closes the source's generated parentheses early. The
Python expression can widen the pinned selection in that case. These are
display-selection differences; scope is not an authorization boundary.

Request headers reflect the last reached hygiene/context stage; an earlier
local reply can retain the ingress headers. Upstream response headers come
from the parser before downstream header rewriting. Known local replies show
their returned headers. The inspector preserves repeated fields and available
original order, but does not claim the Python view's final mutable header state.
Trailer capture uses normalized header pairs. Original trailer field casing
and interleaving of different fields are unavailable.

At startup and after agent-map changes, the CLI derives managed listener paths
with the existing `<ip>_<agent>/proxy.sock` convention under its data directory.
It preserves custom JSON listeners outside that convention. A missing map leaves
explicit listeners in place; a valid empty map removes managed listeners. An
unreadable or malformed map cannot become an empty replacement.

For a running Rust process, listener synchronization updates the JSON recorded
at launch, preserving other fields and file permissions, then sends SIGHUP.
SIGHUP reloads the full configuration, including policy and catalog
inputs. It is not a listener-only operation. The CLI confirms success only
after the same process publishes the requested `reload_id`. A timeout means
the result is unconfirmed; the requested JSON remains for the next reload or
start. It does not imply that the live configuration was rolled back. Processes
launched before configuration-path recording need one restart to use live sync.

The [native state continuity checks](state-compatibility.md) cover installed
restart and replacement.
Stop waits for observed process exit and retains ownership state when an
interrupted stop can be retried. Direct diagnosis and stopped-agent cleanup
preserve persistent homes and operator evidence.

### Runtime and build identity

The lifecycle receipt records the selected executable path, process ID,
process-start token, configuration path, and readiness marker. `safeyolo status`
and `safeyolo doctor` use that receipt to report the running process.
Doctor checks process liveness and that the recorded executable path still
exists. It does not compare the running image's bytes with a file that may have
been replaced after launch.

The authenticated host-admin `GET /admin/runtime-identity` route reports the
instance ID. It does not report the executable's source revision. The sandbox
Agent API does not expose this host-admin route.

`--version` reports the executable's source commit and build profile.
The package's `package-info` and guest receipts bind matching source/profile
inputs. A dirty working-tree build without an explicit full source ID reports
`unknown`; it is not an exact committed candidate. Production installation
uses no Hatch hook, Python package resource or wheel stamp. See
[package identity](installation.md) for package verification.

Guest VM artifacts (kernel, initramfs, rootfs) are rebuilt separately via
`./guest/build-all.sh` — see the top-level README for the full guest-build flow.

**Install dev dependencies and pre-commit hooks:**
```bash
# Install dev dependencies (using uv)
uv sync --group dev

# Install fast commit hooks and the deeper CodeQL pre-push hook
uv run pre-commit install --hook-type pre-commit --hook-type pre-push

# Run the fast hooks manually on all files
uv run pre-commit run --all-files

# Run the Python security-and-quality CodeQL suite used in CI when available
uv run python scripts/check_codeql.py
```

Lens's broader, operator-bound analysis toolbox is a separate locked tool
project:

```bash
uv sync --project tools/acceptance --frozen --only-group static
```

This creates an isolated tool environment and does not change the product
runtime lock. The acceptance graph selects bounded uses of mypy, Semgrep,
pip-audit, Radon, pytest-xdist, and pytest-repeat; its stress-test invocation
layers the small hash-locked pytest plugin set over the exact root project
environment. These tools contribute different evidence, and their findings are
not automatic merge vetoes. In particular, compare static and complexity
findings with the trusted base, and treat parallel or repeated tests as stress
signals rather than proof that a race cannot exist. See `accept-safeyolo.yaml`
in the bundled SafeYOLO skill graphs for the trusted sources, invocations, and
evidence to retain.

The commit hooks mirror CI's fast static checks:
- **ruff** - linting and import sorting
- **py_compile** - Python syntax validation
- **blackbox schema/docs** - validate test documentation and generated coverage
- **check-yaml/json/toml** - config file validation
- **detect-private-key** - prevent accidental key commits

The pre-push hook additionally runs the same CodeQL Python
`security-and-quality` suite as `.github/workflows/codeql.yml` on supported
local platforms. Its first run downloads the checksum-pinned official stable
bundle used by the workflow action (about 600–850 MB on Linux, depending on
whether `zstd` is available) and caches it under
`~/.cache/safeyolo/codeql`. Set `SAFEYOLO_CODEQL_CACHE` to relocate the cache
or `SAFEYOLO_CODEQL_BIN` to use an already-installed matching CLI. An explicit
binary is validated and used on every architecture; an invalid path is a
pre-push failure. Temporary databases and SARIF files are deleted after each
analysis.

GitHub does not yet publish a pinned official stable native CodeQL bundle for
Linux ARM64 ([upstream tracking PR](https://github.com/github/codeql-action/pull/4072)).
On `aarch64` and `arm64`, the default pre-push hook therefore reports that
local CodeQL is unavailable and skipped, and exits successfully without a
download or analysis. GitHub CI CodeQL remains the required analysis gate; the
skip message does not mean that the commit was analyzed locally. Set
`SAFEYOLO_CODEQL_BIN` to an executable matching CLI to opt into real local
analysis on Linux ARM64. `--install-only` fails if neither that override nor a
supported pinned bundle is available, while `--verify-version` and
`--update-bundle` remain platform-independent. When an official stable native
asset becomes available, adding its platform layout and pinned digest to the
manifest enables it without a separate architecture bypass.

Treat CodeQL findings as defects by default. When a finding is a verified
false positive, put a rationale and a query-specific `# codeql[query-id]`
comment immediately before the reported line. The local runner includes
CodeQL's alert-suppression query, so the annotation behaves the same locally
and in GitHub; broad or unexplained suppressions are not appropriate.

`.github/codeql/local-bundle.json` is the single source of truth for the
CodeQL version. CI compares the version selected from GitHub's hosted tool
cache with that manifest and fails clearly on drift. Refresh the manifest and
official release digests with:

```bash
uv run python scripts/check_codeql.py --update-bundle VERSION_FROM_CI
```

Local analysis uses `--no-download`, so after the initial bundle installation
a missing query pack fails instead of contacting a package registry.

## CLI Development

The host entry is `proxy/src/bin/safeyolo.rs`. Add commands through
its existing dispatch and the responsible owner. Keep authoritative
usage strings beside that owner; the documentation checker reads those strings
without importing Python or building Rust. Do not register a Python command or
introduce another production launcher.

Use the affected Cargo test and direct command or installed consumer. Python
fixtures run from the non-package environment prepared with
`uv sync --frozen --group dev`; they do not supply a product CLI.

## macOS VM helper development

On an Apple Silicon Mac with Command Line Tools,
run these commands from the repository root. The production build retains
hardened runtime and the virtualization entitlement. It does not carry
`com.apple.security.get-task-allow`.

```sh
make -C vm build
vm/.build/release/safeyolo-vm --version --json
```

To install a development helper, run:

```sh
make -C vm debug-install
safeyolo doctor
```

This replaces the helper at `~/.safeyolo/bin/safeyolo-vm`. It installs a matching
`safeyolo-vm.dSYM` bundle and `safeyolo-vm.build-info.json` beside the helper.
It does not rebuild the Linux guest tools. Development uses release optimisation
with symbols and adds `com.apple.security.get-task-allow`. Authorised local
debuggers can inspect or modify the helper's memory and execution. Hardened
runtime remains enabled; no library-injection or executable-memory exceptions
are added. Use this profile only where that local debugger authority is acceptable.

The retained package `doctor` reports the installed helper's build identity and
warns when debugger access is enabled. `agent diagnostics` reports the
running helper's private-control status. The helper's `version` and `--version`
commands accept `--json`. Output includes the SafeYOLO and helper versions, Git revision
and dirty state, profile, architecture, compiler, optimisation, symbol profile
and running debug/hardened-runtime flags. Each VM startup also logs its identity.
An older or unmanaged helper produces an explicit identity warning.

On macOS, `safeyolo agent diagnostics AGENT` also checks the shell UDS and reads an
SSH identification within one three-second deadline. A successful UDS connect
alone does not prove shell health. The banner check traverses the helper, vsock
and guest shell bridge to sshd, then disconnects without authentication. Failure
leaves those downstream hops unproven; runtime/control and proxy attachment
observations remain separate. Slow or excessive pre-banner data remains bounded
within the diagnostic.

Start a disposable agent after installing the development helper. Replace
`AGENT` below with that agent's name. From the Mac operator account, attach LLDB:

```sh
lldb -p "$(cat ~/.safeyolo/agents/AGENT/vm.pid)"
```

The Mac must permit developer-tool attachment. Re-signing an executable does
not change the debugger authority of an already-running process. Restart the
disposable agent to test a newly signed helper. Verify a symbol bundle's UUID
against the executable with `dwarfdump --uuid` before using it for an incident.

For an isolated helper selection, build with `make -C vm debug` and set
`SAFEYOLO_VM_HELPER` to the absolute path of
`vm/.build/development/release/safeyolo-vm` for the disposable agent's run.
To restore the production installation, run `make -C vm install-helper` and
restart the affected agents.

The build and install targets verify the actual signature and reject an
unexpected entitlement set, a missing hardened runtime or a profile mismatch.
Swift generates the embedded metadata. The compiled helper's `verify` command
checks the signed bytes, source and running signing posture without Python.
Run `make -C vm verify` when packaging an existing production artifact. To test
both profiles and rejection of a production artifact re-signed with debugger
access, build both profiles and run `python3 vm/test/build-profiles.py` on the Mac.

Inside the confined SSH account, pass `SWIFT_BUILD_FLAGS=--disable-sandbox`
to `make`. This suppresses SwiftPM's additional sandbox while the inherited
Seatbelt profile remains active. The build uses SwiftPM's native backend;
Swift 6.4's default backend currently tries to use `/tmp` during linking under
this profile. Stage dependencies through the approved SSH connection.

For an exported source tree without Git metadata, the build can take a full
`SAFEYOLO_BUILD_REVISION` and `SAFEYOLO_BUILD_DIRTY=yes|no|unknown` from the
exporting build process. The managed build requires a full source revision;
direct `swift build` remains available and reports an unmanaged identity.

The proxy and shell relays each use a dedicated thread with nonblocking socket
I/O. Each direction buffers at most 64 KiB and stops reading while that buffer
is full. Relay establishment has a ten-second deadline from acceptance,
including waiting for a vsock callback. A late callback closes its connection.
Cancellation shuts down both endpoints and releases their owners on the next
relay turn; no relay waits for child work on a shared GCD pool.

A half-close propagates only after its buffered bytes drain. The other direction
can continue sending a response without a lifetime or idle limit. Once both
readers reach EOF, any remaining buffer must make progress within ten seconds
or teardown closes the flow. Completion logs use a separate thread so stderr
backpressure cannot block pumps. Its bounded queue holds 1,024 pending messages;
overflow is counted and reported when logging resumes.

Run `make -C vm test-relays` on macOS for real Unix-socket regression tests.
They exercise 300 held proxy flows alongside shell traffic, backpressure and
byte integrity, half-close responses, establishment/drain timeouts, cancellation,
late callbacks, closed idle shell clients, blocked logging and return to the original open-FD count. This
suite tests the native relay implementation; real VZ/guest acceptance is still
needed for framework integration and guest services.

Run `make -C vm test-admission` for connection-limit tests. They check rejection
before VZ connection creation, concurrent callers, pending attempts, slot reuse,
and terminal callbacks arriving after a timeout. The guest forwarder tests in
`cli/tests/test_guest_proxy_admission.py` use real socat with a local Unix-socket
substitute for VZ. The Linux case also executes the native guest helper. Build
`guest/command` in release mode or set `SAFEYOLO_GUEST_HELPER` to a built Linux
executable. The installed relay check in `tests/blackbox/installed_guest_proxy_relay.py`
uses a disposable Linux instance and the packaged host launcher to exercise UID
selection, port 8080, storage recovery, and a controlled Codex turn. The
admission tests verify queueing, continued traffic on an existing flow,
slot reuse, and Linux UDS admission. They do not establish the native
framework's resource ceiling. See [connection admission](microvm-architecture.md#connection-admission-on-macos)
for the shipped limits and their scope.

Run `make -C vm test-control` for native control-channel tests. They deliberately
leave relay executors unscheduled, hold a partial control request open, and
verify status/dump responsiveness, process-instance checks, private auditing,
cancellation acknowledgement versus observed closure, and listener cleanup.
The [host VM diagnostics](agent-debugging.md#inspect-a-macos-vm-helper-from-the-host)
describe the supported operator commands and the evidence each one provides.

## Testing

For push and pull-request CI, the general selector must read the complete Git
comparison and classify every changed path. Known component and shared inputs
retain their checks. CodeQL-only inputs run the focused CodeQL tests and lint
without native build or packaging selection. If comparison or classification
fails, the selector reports the reason. The general workflow also validates
native impact with the same shell selector as the native workflow. That selector
classifies every path before it sets any producer output.
The existing required `Lint`, `Test CLI`
and `Test Addons (Python 3.12)` checks then fail through their selection guards.
A passing native job cannot clear that failure. Scheduled and manual integration
runs remain explicit full selections.

The assurance snapshot, `tools/assurance/accepted.json`, is data for the trusted
proxy drift and exact-head map checksum workflows. The selector reads regular
Git files at the compared revisions and reports the changed snapshot fields.
The snapshot alone selects no general CLI, Addons, lint, site or native work.
Checker, rule and workflow code changes retain their existing checks. Known
mixed changes retain the combined checks. Unknown snapshot fields or assurance
files fail classification before selected work starts. Routing approves no
checker pin or source, operation or input baseline; independent security review
and the separate assurance workflows retain those decisions and checks.

**Run tests:**
```bash
uv sync --group dev
uv run pytest tests/ -v          # unit + integration; integration needs running proxy
uv run pytest tests/test_http_integration.py -v   # integration only
```

**Run CLI tests:**
```bash
uv run pytest cli/tests/ -v
```

For CLI discovery, stopped-agent status and human-output checks on Linux and
macOS, use the existing Python contract group from the repository root.
First select a directory containing
`safeyolo` built from the same production sources as the checkout. Set
`SAFEYOLO_NATIVE_ARTIFACTS` to that directory. The profile defaults to
`production`; set `SAFEYOLO_BUILD_PROFILE=debug` for a development binary.
After the Python test environment is prepared, run:

```bash
uv run --frozen pytest -v tests/proxy_contracts/test_native_human_cli.py tests/proxy_contracts/test_native_help.py
```

These cases use temporary instances and require only the selected CLI and tmux.
Credential input, storage, host lifecycle, mount, ownership and terminal
contracts use the matching `safeyolo-proxy` executable. Select it with
`SAFEYOLO_RUST_PROXY` and run
`tests/proxy_contracts/test_native_host_cli.py`. On Linux, that group also needs a
C compiler for its controlled runsc fixture, `uidmap`, and owned subordinate IDs.
Proxy startup uses the pinned NATS test binary and isolated test ports.

A change to only these Python suites selects the process contract job on Linux
and macOS. It reuses qualified source-matched CLI, CLI/proxy or host CLI/Coord/proxy
inputs and runs the candidate assertions again, without Cargo. The source comparison includes
the shipped tmux launch scripts. Build settings, platform, producer attempt,
successful qualification, and archive and executable digests must match.
Recovery and host journeys require matching `safeyolo-coord` with the CLI and
proxy. CLI-only and desktop consumers keep their narrower inputs.
An old passing test does not qualify changed assertions. If no eligible input
exists, the job builds only the required production executables. Shared and mixed
source changes keep the wider build and affected process tests. Full contract
runs discover the same Python cases. Private vault and runtime logic retains
its Rust tests. The opt-in rootfs remapping case retains its Rust route.
Admin agent lifecycle, desktop presentation, delegation and web publication
use the matching CLI/proxy processes and the existing Linux namespace fixture. Run their assertions without
Cargo:

```bash
uv run --frozen pytest -v tests/proxy_contracts/test_native_desktop.py tests/proxy_contracts/test_native_desktop_approvals.py tests/proxy_contracts/test_native_desktop_delegation.py tests/proxy_contracts/test_native_web_publication.py tests/proxy_contracts/test_native_desktop_optional.py tests/proxy_contracts/test_native_agent_lifecycle.py
```

These tests also require `socat` and a C compiler. The optional lifecycle tmux
case requires `tmux`; pytest reports a skip when tmux is absent. Test-only
changes select the Linux process job and reuse matching qualified executables. Production desktop
changes retain runtime, private Rust logic, platform and independent security
checks. The browser case requires the explicit `SAFEYOLO_DESKTOP_BROWSER_PYTHON`
opt-in, Playwright, noVNC 1.6 assets, the native guest helper, Xvfb, x11vnc and
`SAFEYOLO_DESKTOP_STORAGE`. The model case requires `SAFEYOLO_INJECTED_REQUESTER`
and private `SAFEYOLO_INJECTION_EVIDENCE`. Missing opt-ins are skips. Controlled
backend results do not prove an installed guest or an operator-device journey.
Credential command adapters select CLI and host process
contracts. The main entrypoint,
shared dispatcher and launcher keep broader qualification.

For lab recovery, external-ingress reloads and ephemeral-instance cleanup,
select matching `safeyolo`, `safeyolo-proxy` and `safeyolo-coord` binaries in
`SAFEYOLO_NATIVE_ARTIFACTS`. The following command runs the existing command
and transport journeys without Cargo:

```bash
uv run --frozen pytest -v tests/proxy_contracts/test_native_host_journeys.py
```

The tests check the source and profile identities before starting temporary
instances. They retain cancellation, peer ownership, explicit asset reuse,
path refusal and cleanup checks. They require tmux. The source-only check in
`tests/test_native_runtime_dependency.py` also needs no Rust compilation.
On macOS, the Lab case also consumes the matching Linux guest Coord artifact
from `SAFEYOLO_GUEST_ARTIFACTS`, or `guest/command/target/release` by default.
Required quick Python checks run the package-fixture group beside the workflow
group, with separate temporary roots. The job waits for both groups and fails
if either group fails. The required job name and test selection remain in place.

**Test credential detection:**
```bash
# Start SafeYolo and add a test agent
safeyolo start
safeyolo agent create scratch --workspace "$HOME/scratch" --host-script "$SAFEYOLO_CONFIG_DIR/assets/contrib/claude-host-setup.sh"

# Shell into the agent and issue requests through its per-agent socket
safeyolo agent shell scratch
$ curl -H "Authorization: Bearer sk-test123..." https://api.openai.com/v1/models
# Should return 403 (blocked) with X-Blocked-By header

$ curl https://httpbin.org/get
# Should return 200 (allowed)
```

## Repository skill discovery

The repository ships [readme-usability](../cli/src/safeyolo/agent_context/skills/readme-usability/SKILL.md)
for README and onboarding work, and
[operator-ux](../cli/src/safeyolo/agent_context/skills/operator-ux/SKILL.md)
for operator journey implementation and review. Edit each canonical skill under
`cli/src/safeyolo/agent_context/skills/`. The checked-in directory symlinks under
`.agents/skills/` and `.claude/skills/` expose those sources to Codex and Claude
Code. `AGENTS.md`, also imported by `CLAUDE.md`, requires the relevant skill.
The operator-ux skill reads the authoritative interaction contract from the
target checkout at the revision under review; it does not ship a second copy.

The bundled Codex and Claude host setup scripts also stage discovery links in
agent homes. SafeYOLO copies the skill into the read-only `/safeyolo/skills/`
share on each run. New agents receive the links through normal host setup.
Existing agent homes outside this checkout need the bundled host setup reapplied
once after upgrade: stop the agent, then use the run command’s `--host-script`
option with its **existing** alias or path (for example, `@codex`, `@codex-coord`
or `@claude`). Preserve any coordinated or custom variant. Ordinary restarts refresh
skill contents but do not rerun host setup to add missing discovery links.
No skill-specific wiring is required. Unrelated
user-owned skills at the same discovery path are preserved and reported as a
setup conflict.

Both harnesses can select skills from their descriptions. Explicit invocation
uses `$readme-usability` or `$operator-ux` in Codex, and `/readme-usability` or
`/operator-ux` in Claude Code. If a running
harness does not show the newly added skill, restart that harness. Discovery
makes a skill available; it does not prove a particular model used it.
Custom launchers that do not run the bundled setup still get repository discovery
when working in this checkout. This does not install a skill into Claude's web
application. See the supported discovery rules for
[Codex](https://learn.chatgpt.com/docs/build-skills#where-codex-loads-local-skills)
and [Claude Code](https://code.claude.com/docs/en/skills#choose-where-skills-load).

## Documentation drift protection

All authoritative prose changes must follow the project
[technical-writing rule and lossless review checklist](technical-writing.md).
The rule uses Simplified Technical English principles for clarity without
claiming formal ASD-STE100 compliance. Automated drift checks support that
review, but they do not judge whether a rewrite is clear or lossless.

User-facing docs listed in `scripts/doc_allowlist.toml` are guarded by
six pre-commit hooks that fail CI when a claim in a doc no longer matches
the code. Each mechanism addresses one drift class; together they cover
the five drift classes we've actually observed in this repo.

### The six checks

| Check | Script | Catches |
|---|---|---|
| Marker co-change | `check_skill_markers.py` | Source lines with `# DOC:` markers edited/removed without a matching doc update |
| CLI-flag drift | `check_doc_cli_flags.py` | Docs referencing `safeyolo <cmd>` commands or flags that don't exist |
| Constants-in-prose | `check_doc_constants.py` + `doc_constants.toml` | Pinned values in code no longer matching what docs quote |
| Repo-relative links | `check_doc_links.py` | `[text](path)` / `[label]: path` references to moved or renamed files |
| Forbidden phrases | `check_doc_forbidden.py` + `doc_forbidden.toml` | Stale mechanism claims after the enforcing code was deleted (no anchor left to mark against) |
| Agent token argv | `check_agent_token_argv.py` | Agent API curl examples that expand the bearer into `-H` / `--header` process arguments |

An additional soft check, `audit_doc_coverage.py`, reports which docs
carry how many bindings and which curated security keywords appear in
any doc without a binding. Run it manually — it's a visibility tool,
not a gate.

### Where the allowlist lives

The shipped-docs allowlist is `scripts/doc_allowlist.toml`, with two
tiers reflecting the two audiences:

- `user_facing_docs` — human-operator docs (`README.md`, `SECURITY.md`,
  `docs/*`, `guest/README.md`, `cli/README.md`, `contrib/*.md`). Explicit
  list, no globs.
- `skill_files` — agent-facing docs shipped INTO agent sandboxes as part
  of the safeyolo skill (`SKILL.md` + `references/*.md`). Glob patterns
  allowed — new reference files get automatic coverage.

Both tiers are exposed via `scripts/_doc_config.py` as
`USER_FACING_DOCS`, `SKILL_FILES`, and their union `ALL_SHIPPED_DOCS`.
The link and CLI-flag checks scan the union. The marker check accepts
DOC refs pointing at either tier. The audit tool reports per-tier
binding counts. Design/planning docs (`docs/*-design.md`,
`docs/FUTURE.md`, etc.) are deliberately out of scope — they describe
intent, not runtime behaviour.

`doc_forbidden.toml` and `doc_constants.toml` rules each declare their
own `docs = [...]` list independent of the allowlist, so a rule can
target any file in the repo (used, for example, by the
`skill-must-use-uv-run-pre-commit` rule that scans the skill reference
file directly).

### Where to place a `# DOC:` marker

**Rule of thumb: place the marker on the specific expression that, if
changed, would invalidate the doc claim.** Check semantics are "edits
and removals fire; pure declarative additions do not" — so the marker
line needs to actually change when the enforced fact changes.

Concrete choices used in this repo:

| Kind of claim | Marker location | Example |
|---|---|---|
| Typer command exists | The `def cmdname(` line | `def start(  # DOC: README.md` |
| Typer flag exists (specific flag) | The `"--flag"` string line, not the `def` | `"--dev",  # DOC: docs/DEVELOPERS.md` |
| Pinned constant (shell) | The assignment line | `ROOTFS_SIZE_MB="${ROOTFS_SIZE_MB:-2048}"  # DOC: guest/README.md` |
| Security invariant (specific expression) | The enforcement expression | `HTTPServer(("127.0.0.1", port), ...)  # DOC: SECURITY.md` |
| Class-level property (whole class defends the claim) | The `class Foo:` line | `class AdminShield:  # DOC: SECURITY.md` |
| Function-level property (whole function defends the claim) | The `def foo(` line | `def hmac_fingerprint(...):  # DOC: SECURITY.md` |

A marker can list multiple docs: `# DOC: SECURITY.md, README.md`.
Anchors (`# DOC: docs/AGENTS.md#agents-section`) are advisory in v1.

### Adding a new claim to a user-facing doc

1. **CLI reference** (a `safeyolo` command or option) → no action needed; the
   CLI-flag check catches broken references automatically. If you want
   the reverse binding ("changing this flag reminds me to update the
   doc"), add a `# DOC:` marker per the table above.
2. **Pinned value** (version, size, IP, path) → add an `[[assertion]]`
   to `scripts/doc_constants.toml`. Use `must_contain_any = [...]` when
   several phrasings are equivalent (e.g. `["127.0.0.1", "loopback only"]`).
3. **Security or behavioural invariant** → place a `# DOC:` marker on
   the specific enforcement expression per the table above.
4. **Claim about a mechanism that could be removed later** → add a
   `[[rule]]` to `scripts/doc_forbidden.toml` listing the phrases that
   should never appear if the mechanism is gone. This is the check that
   catches "the code that used to defend the claim was deleted" — no
   marker helps there because there's nothing left to mark.
5. **Referenced file path** → the link check handles it automatically
   once the path is in a `[text](path)` or `[label]: path`.

Run `uv run pre-commit run --all-files` locally to verify all six checks pass.
Run `uv run python scripts/audit_doc_coverage.py` to see current coverage per
doc and per security keyword — useful for planning what to mark next.

### When *not* to add a marker

- **Design or planning doc** — out of scope; those describe intent.
- **Prose that describes a behaviour enforced by absence of code**
  (e.g. "no external network interface" is defended by the absence of
  bridge configuration — no line to mark). Cover it with a
  forbidden-phrase rule for the stale-mechanism variant, or a
  constants-in-prose assertion for a specific verifiable value.
- **The same claim already has a marker at a stronger enforcement site.**
  One marker per claim is fine; N markers on the same claim add churn
  without extra coverage.

## Contributing

### Contribution Process

1. **Fork and clone** the repository
2. **Create a branch** for your feature/fix
3. **Write tests** for new functionality
4. **Run tests** to ensure nothing breaks
5. **Submit a PR** with a clear description

### Coding Standards

All contributions must:

- **Pass syntax checks** - CI runs `python -m py_compile` on all Python files
- **Pass tests** - All existing tests must pass, new features need tests
- **Support Python 3.12 and 3.13** - CI tests both versions
- **Use type hints** - For function signatures (not enforced by CI yet, but preferred)
- **Follow existing patterns** - Match the style of surrounding code

**Code style:**
- Use descriptive variable names (no single letters except loop counters)
- Keep functions focused and single-purpose
- Add docstrings for public functions
- Follow the Python defect-prevention rules below for exception handling.

#### Python defect prevention

Apply these rules to changed code during implementation and independent review.
They address recurring findings; they do not require unrelated cleanup in every
pull request.

- **Reuse the existing implementation.** Before adding a parser, configuration
  writer, subprocess wrapper, or state helper, find the repository's existing
  entrypoint and its tests. Use the established helper when it fits. For
  structured formats such as TOML, use the existing parser/writer rather than
  a regular expression that guesses at the format.
- **Catch only failures the code can handle.** Keep the `try` block focused on
  the operation that can raise the expected exception. Do not turn an
  unexpected failure into an empty result or a success return. A handler must
  recover, propagate, or report the failure through the existing error path;
  logging alone does not make the failed operation successful.
- **Explain deliberate exception suppression.** An expected race can be
  harmless: for example, another process created a directory that the next
  operation will open and validate. Catch the specific exception and state why
  continuing is correct at that handler. Do not add a generic comment, switch
  to `contextlib.suppress`, or log and continue merely to silence a finding.
  Test material recovery paths and ensure unexpected errors remain visible.
- **Preserve cancellation and shutdown.** Do not use bare `except:` or
  `BaseException` as ordinary application error handling. Prefer `finally` or
  a context manager for cleanup. If a worker boundary genuinely must catch
  `BaseException`, explain and test how cancellation, `KeyboardInterrupt`, and
  `SystemExit` reach the caller or terminate the worker. Do not silently convert
  them into normal task success.
- **Remove dead code, not required work.** Delete unused imports, variables,
  constants, and expressions when they have no purpose. If a call is needed
  for its effect, keep the call without an unused assignment. Use `_` for a
  deliberately unused unpacked value. Do not rename a value to `_value` just
  to hide a missing check or discard error information the caller needs.
- **Keep imports consistent and dependencies one-way.** Reuse the file's
  existing import style for a module instead of importing it both directly
  and through `from`. Put genuinely shared behaviour in an existing common
  module when possible, rather than making two command modules import each
  other. A local import can be appropriate for optional or deferred loading;
  explain that need instead of using it to conceal a new cycle. Preserve
  intentional public re-exports and document their consumers.
- **Distinguish valid Python from scanner mistakes.** An ellipsis in a
  `typing.Protocol` method declares an interface; it is not an unfinished
  implementation. Check the reported symbol and its callers before changing
  behaviour or removing an apparent unused export. For a verified false
  positive, use the existing query-specific CodeQL suppression with a concrete
  rationale. Do not suppress the rule across a file or repository.

Run the configured Ruff checks on changed Python paths during development and
the existing pre-commit hooks before publication. A clean Ruff result is not
equivalent to a clean CodeQL analysis: their coverage differs. If local CodeQL
is unavailable, retain that limitation and inspect the GitHub analysis findings
for the candidate; a successful analysis/upload job does not mean no findings.

### Acceptance tooling

For SafeYOLO, tracked lockfiles, package manifests, pre-commit and CI
configuration, and build/rootfs/install scripts form the dependency inventory
until a unified software bill of materials (SBOM) manifest exists. An
operator-bound acceptance graph supplies the separate validation-tool
inventory. Use both from the trusted base revision; a candidate's changes to
these inventories remain review subject matter, not standing approval to
install new tools. The factory reviewer contract defines installation authority
and how to request a tool outside those inventories.

For changed production Python, the trusted-base Ruff installation supports the
configured lint pass and this focused structural-complexity check:

```sh
uv run ruff check --select C901,PLR0911,PLR0912,PLR0913,PLR0915 <changed-production-python-paths>
```

Replace the placeholder with the changed production Python paths. Inspect
flagged symbols and compare with the base when attribution is unclear. A tool
finding is evidence, not an automatic veto: report new material complexity and
code smells; keep pre-existing findings, minor cleanup, and preferences
non-blocking. The command supplements the configured lint and static checks;
it does not replace independent acceptance of the behaviour being changed.

For a Python dependency repair, run the focused dependency controls from a
Linux repository checkout with Python 3.12 or 3.13 and Bash. Install fish and
zsh to exercise their activation controls; the tests report skips when a shell
is absent. Run as an ordinary user; root skips the failed-deletion control.
Use the configured proxy and certificate authority for package downloads.
These commands create the two frozen environments and run the controls:

```sh
uv sync --frozen --group dev
uv sync --project tools/acceptance --frozen --only-group static
uv run --project tools/acceptance --frozen --no-sync python -m unittest discover -s tools/acceptance/tests -p test_acceptance_dependencies.py -v
uv run --frozen --no-sync python -m unittest discover -s tools/acceptance/tests -p test_hook_dependencies.py -v
```

Expected result: both test runs pass. The controls exercise JSON Web Token
(JWT) verification, Semgrep and Model Context Protocol (MCP) authentication,
HTTPS proxy certificate policy, chunked response parsing, virtualenv
configuration, repeated activation-template substitution, fish quoting, zsh
prompt substitution and Bash prompt decoding and expansion. The virtualenv
controls also execute generated POSIX launchers at paths with spaces, long
shebangs, quotes and backslashes through both seeders. They check rewritten
pip-seeder RECORD hashes, failed symlink deletion as an ordinary user, and
creation over prepared executable and library directory links. The filesystem
controls also exercise existing, dangling and hard-linked generated files,
current umask after a warm seed cache, metadata deletion paths, and
stdlib-venv configuration boundaries. External target content and modes must
stay unchanged. Activation controls cover Bash 4.2 compatibility and xonsh
literals decoded as UTF-8, GBK and Big5. The xonsh control checks generated
literals; it does not run a xonsh shell. Download controls reject altered bytes
before cache promotion or pip-seeder installation, even when the downloader
reports a different, valid file in its output.
The acceptance dependency controls also exercise
OpenTelemetry propagation limits, whitespace parsing and Semgrep trace/log
export with requests and threading instrumentation. HTTP fixtures
listen on disposable loopback ports and close after each test. The seed-wheel
test downloads the pip version in the acceptance lockfile from the default index, verifies its
published PyPI digest, and checks rejection after altering the downloaded
file. The tests remove their temporary files.

A lockfile update changes the tool selected by the next frozen sync. It does
not replace activation scripts or launchers in existing environments. After
the development sync, run `uv run --frozen --no-sync pre-commit clean`, then
the normal hook command to recreate cached hook environments. Recreate other
environments made by virtualenv with the updated tool and their normal
creation command.

Virtualenv repairs initial seed launchers. It does not patch pip's vendored
distlib. Virtualenv 21.14.13 bundles pip 26.2.2 with vendored distlib 0.4.2.
A later pip installation,
reinstallation or upgrade can generate an unsafe POSIX launcher again when an
attacker-influenced interpreter path contains shell syntax and needs a shell
wrapper. Spaces or a long shebang select that wrapper. Running the launcher
then interprets the path as shell syntax. Environment recreation repairs the
initial launchers only; it does not protect later pip writes.

These Linux controls do not execute Windows batch activation. Upstream
virtualenv retains its custom-index exceptions to PyPI digest comparison.
Missing default-index digest metadata refuses the downloaded bytes; a bundle
request can then fall back to the verified embedded wheel. The controls check
that fallback and the default-index path with published metadata. They do not
establish integrity for custom-index exceptions.

### Independent review tools

These SafeYOLO project bindings apply to the reviewer in either the native or
message software workflow. The selected role contract owns the lifecycle and
independent judgment. Repository instructions and a role-scoped brief locate
these tools; a brief can bind an approved rule pack or environment without
copying this guide. Another repository supplies its own tool guidance.

For Rust, start with the changed behavior and the relevant Cargo test or
direct probe. Use rustfmt or Clippy on the affected crate when it can expose a
real problem; inspect their warnings rather than requiring a broad clean run
for every correction. For each Rust feature or fix, run the small Semgrep rule
pack bound by the trusted brief when its path is readable. Scan first-party
production source. If no pack is bound, use `p/rust` on changed production
files when available. Use `p/python` on changed production Python files when a
pattern scan helps the review. Exclude test-only files; do not treat matches
inside inline test modules as production findings. The repository's tested
local rules may add a specific check.

From the clean candidate checkout, give Semgrep `--baseline-commit` with the
committed starting point for the first review. For a correction, compare with
the last commit reviewed independently and carry forward still-valid
decisions. If the chosen commit is not an ancestor, use its merge base with
the candidate. Keep the same rules for the base and candidate. This reports
new matches without asking the reviewer to re-triage every old one. Check scan
errors, exclusions, and findings. An old match needs fresh review when the
candidate changes its code, guard, caller, or input path, even if baseline
mode filters it. For each new or newly relevant match, decide from the code or
a focused probe whether it is a defect, a justified dismissal, or an
unresolved concern. Do not add blanket `nosemgrep` comments to hide old
matches. Report a genuine unrelated defect to the coordinator for separate
work; it blocks this candidate only if the candidate introduces or worsens it.
The rule pack is a review tool, not a required handoff artifact. If the pack
is missing, give the coordinator the exact path and continue behavioral
review. Block only if the missing scan is needed to decide a material security
claim.

CodeQL database creation and global data-flow queries are not quick per-
feature checks. Do not build a new database or run a broad suite for each
candidate or correction. A coherent integrated checkpoint or a specific
security question may justify an approved Rust CodeQL run. Report the
completed query result and its limits; a failed, skipped, or unsupported scan
proves nothing. If a material analysis needs a tool that is not available on
an approved route, tell the coordinator the exact gap and continue the
behavioral review where possible.

When Rust sensitivity testing needs candidate and mutant executables, use one
stable scratch source tree and one Cargo target for the complete batch. Do not
create a worktree, full source copy, or target for each mutant. Bind that
target to the stable scratch path with `SAFEYOLO_CARGO_SOURCE_BATCH` and
`SAFEYOLO_CARGO_SOURCE_ROOT` on every `scripts/cargo_with_space.sh` call. The
wrapper rejects a replacement source tree at the same scratch path. Build and
hash the candidate first. Before each mutant, restore the changed files, apply
the mutation, and run `cargo clean -p` through the wrapper for every locally
changed Cargo package. Build and hash each mutant. Restore and rebuild the
candidate last; its hash must match the first candidate build, and mutant
hashes must be distinct. Retire the disposable target after the disposition
while preserving required binaries, patches, commands, hashes, and results.

### Review evidence

When a change needs a binary, record the existing build and focused test with
`tools/review_evidence.py`. The recorder uses the author's ordinary environment.
It does not need a GitHub check-writing credential. Keep the binary, build
record, test record and log on the workers' shared storage until Lens consumes
them. A verification run hashes the existing file and leaves it in place.

In a clean, committed checkout on the build machine, wrap the build command
you already need. Select the binary's existing output path. Use a readable
shared output directory for the two records. In this example, the shared
directory `/evidence/my-change` already exists. Its `target` directory is the
selected shared Cargo target, so the binary and records are all readable by Lens:

```sh
python3 tools/review_evidence.py build \
  --binary /evidence/my-change/target/release/safeyolo \
  --output /evidence/my-change/build.json \
  --compiler "$(rustc -vV)" --profile production --target "$(rustc -vV | sed -n 's/^host: //p')" \
  -- env CARGO_TARGET_DIR=/evidence/my-change/target \
     scripts/cargo_with_space.sh build --release --locked \
     --manifest-path proxy/Cargo.toml --bin safeyolo
```

The recorder sets `SAFEYOLO_BUILD_REVISION` to the committed source for the
build. It records that source, the binary SHA-256, build command, compiler,
profile and target. For a compiled test executable, add `--test-binary` so
changes to external test source also invalidate that executable. A production
runtime can be reused after external tests change. Embedded tests, shipped
skills, build scripts and `docs/AGENTS.md` remain build inputs. For Rust host
binaries, pass `--input-scope rust-host` so non-Rust repository changes (such
as workflows or assurance metadata) do not invalidate the build record while
all Rust crates, Cargo/toolchain config, embedded assets and build scripts
remain hashed.

From the same checkout, record the focused test that exercises the change.
Replace the example arguments after `--` with that test's arguments. The
`{binary}` placeholder selects the recorded executable:

```sh
python3 tools/review_evidence.py test \
  --build /evidence/my-change/build.json \
  --output /evidence/my-change/review-evidence.json \
  -- '{binary}' dispatch check-site
```

For a Python contract test that selects its binary through an environment
variable, use the fixture's existing selector, for example
`--binary-env SAFEYOLO_NATIVE_CLI`, or stage multiple verified builds into a
read-only directory with `--extra-build` and `--artifacts-env SAFEYOLO_NATIVE_ARTIFACTS`,
followed by the existing Python test command. The recorder runs the command and
retains its selector, source, selected binary checksum(s), exit code and log
checksum. It returns the test's exit code and reports indirect binary use as
unverified. A selector alone does not establish that the test ran the binary.
The `verify` subcommand therefore refuses indirect commands, including
successful tests, until their actual binary use can be established; use
`verify-artifacts` to validate all staged multi-binary build records and
checksums separately while confirming fixture consumption from the test log.
Direct commands beginning with `{binary}` remain verifiable (including when
combined with `--artifacts-env`). Lens must still check that the test exercises
the changed behavior; metadata does not establish coverage or independent
acceptance. A failed result remains available for diagnosis and cannot pass
verification. Use a fresh output filename for each test attempt.

In the PR's **Verification** section, include the printed source, checksum,
command and result. Add one plain reference line:

```text
Review evidence: /evidence/my-change/review-evidence.json
```

For a hosted build, use the same recorder around its existing build and test.
Pass the existing job display name in `--actions-job` and its test step name in
`--actions-test-step`. The verifier checks that step's successful Actions result.
Upload `review-evidence.json`, its `.log` file and the binary in the existing
Actions artifact. Place the record at the artifact root and keep its binary
path relative within that artifact. Use the resulting artifact link instead
of a local reference:

```text
Review evidence: https://github.com/craigbalding/safeyolo/actions/runs/RUN_ID/artifacts/ARTIFACT_ID
```

The trusted factory verifier runs from an adopted checkout, outside the
candidate's execution environment. Its Git object store must contain the PR's
base/head and recorded build/test commits. Its shared root must be Lens's
nonsecret evidence mount; its scratch directory must be disk-backed. Run:

```sh
python3 -I tools/review_evidence.py verify \
  --repository /path/to/trusted-git --pr PR_NUMBER --head FULL_HEAD_SHA \
  --shared-root /evidence --scratch /path/to/download-scratch
```

The verifier reads candidate Git objects and evidence as data. It does not
check out, import or execute candidate code. Local paths cannot escape the
selected share through links. Hosted verification checks GitHub's artifact
digest, producer source/attempt, retained binary and test result. It can report
when the artifact and passing test are available, while unrelated jobs continue.
Missing files, changed bytes, missing or failed test results and changed build
inputs fail verification. A new head needs a new verdict. Test-only changes
can reuse the build but need the current test result. Unchanged test inputs
permit reuse after a documentation edit.

The command emits the check name, selected head, verdict, summary and evidence
reference as JSON. It does not publish a GitHub check or change repository rules.
The trusted publication route is a separate protected binding. That publisher
must run an adopted verifier outside candidate execution and keep its credential
outside author environments. It must confirm the current head before posting
**Review evidence** and invoke verification for new heads, changed evidence and
newly available Actions artifacts. Configure the required check with the selected
App's `integration_id`; a same-name candidate-authored or GitHub Actions result
does not satisfy that binding. Source publication alone does not establish this
activation. The remaining live publication and author/consumer proof belong to
[#1920](https://github.com/craigbalding/safeyolo/issues/1920).

Documentation-only changes pass without a binary. For another change that
needs no binary, the trusted reviewer can supply `--no-binary` with the reason;
the candidate cannot select that option in its evidence. Lens still makes the
independent acceptance decision through the normal review contract.

### Repository publication

For SafeYOLO GitHub records, use operator-provisioned authenticated `gh` for
repository/work-item identity, issue and pull-request metadata, checks and
mutations. Use native Git for source transport, including fetch, branch,
commit and push. Use the GitHub App Connector only when `gh` is unavailable,
fails or lacks the operation. Do not repeat a successful lookup through both
paths or reconstruct source through GitHub content/diff APIs. Keep credentials
out of source, URLs, logs and messages.

Before publishing a native code output, push the coherent candidate and create
or update one pull request linked to its requirement. Independently verify
that the pull-request head equals the pushed local commit. Use this immutable
`target_ref`, with the actual owner, repository, number and full head SHA:

```text
https://github.com/<owner>/<repository>/pull/<number>/commits/<full-head-sha>
```

The selected native contract uses `publish_work_output` and `complete_work`;
this project binding adds no message handoff. The message contract instead
uses its declared review and completion responses.

Record independently accepted issue criteria and evidence through the selected
reviewer. Read the current issue before editing to preserve other changes.
When correcting a published comment, edit its explicit comment ID and read it
back; do not use `gh issue comment --edit-last`. If recording fails, retain
the accepted result and exact missing publication for the coordinator's
recovery. Publication failure does not erase review, and unrecorded evidence
must be reconciled before issue closure.

### HTTP/2 gate verification

From the repository root on Linux, use Rust 1.94.0, the frozen development
Python environment, and an existing compatible Cargo target. The build and
tests start only owned local fixtures. The contract test also needs the matching
native CLI for its gateway credential fixture:

```sh
CARGO_TARGET_DIR="$PWD/proxy/target" SAFEYOLO_CARGO_RESERVE_GIB=10 scripts/cargo_with_space.sh build --manifest-path proxy/Cargo.toml --release --locked --bins
SAFEYOLO_NATIVE_CLI="$PWD/proxy/target/release/safeyolo" uv run --frozen --no-sync pytest -q tests/proxy_contracts/test_http2_gate.py tests/proxy_contracts/test_http2_gate_timing.py tests/proxy_contracts/test_http2_contract.py
```

The default run checks cold and warm session reuse, origin-visible prefixes,
delayed END_STREAM, policy decisions and reloads, generated request resets,
negotiated stream limits, a stalled response reader, GOAWAY, parent routing and
bounded repeated work. The race fixture compares a simultaneous release with
a serial control. Timing thresholds and the real idle timeout run only when
explicitly selected.

For the timing comparison, stop unrelated heavy work on the selected Linux
host. The generator pins itself, its origin threads and the inherited proxy to
two available CPUs. The reference command uses one Tokio worker. Worker count
can affect the completion spread and packet grouping; record the selected
count with the result. Keep the same origin, binary and generator for both lanes.
Use a new disk-backed test directory outside the checkout:

```sh
SAFEYOLO_NATIVE_CLI="$PWD/proxy/target/release/safeyolo" SAFEYOLO_H2_GATE_BENCHMARK=1 SAFEYOLO_H2_GATE_LIFECYCLE=1 TOKIO_WORKER_THREADS=1 uv run --frozen --no-sync pytest -q -s --basetemp=/var/tmp/safeyolo-h2-gate tests/proxy_contracts/test_http2_gate_timing.py
```

The output names the timing JSON and fixture TLS key file. Each lane uses 100
warm batches of 20 requests. The JSON records the origin's monotonic completion
spread per batch, median, p95, connection and stream IDs, received H2 frames,
CPU affinity, source revision and process memory/FD observations. Compare proxy
p95 with `max(2 ms, 2 × direct p95)`. Investigate consistent median inflation
above 1 ms. The idle witness observes origin closure, reconnection, and a gated
upload whose response finishes before its request.

TLS reads do not identify TCP segments. For packet proof, use an isolated
Linux host with capture permission. Set `SAFEYOLO_H2_GATE_ORIGIN_PORT=49484`
for the benchmark, and start `tcpdump -i lo -s 0 -w gate.pcap 'tcp port 49484'`
before the test. Stop and join that capture after the test. Use
[TShark](https://www.wireshark.org/docs/man-pages/tshark.html) with the printed
fixture key file to decode `gate.pcap`. Match each batch's peer port and H2
stream IDs to the captured END_STREAM frames. Count the actual TCP segments
that contain those frames, including reassembled records. Retain that result
with the exact tested revision. Report different segmentation explicitly;
application timestamps alone do not prove one-packet or two-packet delivery.

### Testing Requirements

Before a PR, run quick focused checks of the changed behavior, including useful
negative controls. Add the relevant Linux/macOS checks for platform changes.
Full-suite success, product installation and the hardware matrix are not routine
PR gates. Complete retained Python/CLI and Rust process contracts run overnight
across supported hosts; next-morning discovery is accepted. Installed systrap,
actual KVM and physical Apple Silicon VZ observations retain the boundaries and
current automation limits in the [blackbox guide](../tests/blackbox/README.md).

For a CLI change, select its affected test module, for example:

```sh
uv run --frozen pytest -q cli/tests/test_config.py
```

For changed Rust code, use the focused Cargo test and Ubuntu Clippy check through
`scripts/cargo_with_space.sh` with Cargo's available-CPU default on the configured
factory host. Set a lower job limit when current memory or contention measurements
require it. Preserve build serialization, resource observation and the configured
disk guard. Broaden testing when an observed result warrants it, not to obtain a
full-suite badge for each candidate.

### Pull Request Guidelines

- PRs should address a single concern (bug fix, feature, refactor)
- Include tests for new functionality
- Update documentation if adding user-facing changes
- Keep commits atomic and well-described
- CI must pass before merge

### Areas for Contribution

- New credential patterns for additional providers
- Notification backends (Slack, Discord, email)
- CLI improvements
- Documentation
- Test coverage

## Example Integrations

The `contrib/` directory contains example integrations you can use as templates:

| Integration | Description |
|-------------|-------------|
| `contrib/claude-code-chokepoint/` | **Recommended**: Claude Code in enforced chokepoint mode |
| `contrib/monitors/` | Log monitoring and visualization tools |
| `contrib/notifiers/` | Push notifications via ntfy with optional approval buttons |

See [contrib/README.md](../contrib/README.md) for the integration pattern and how to build your own.

**Ideas for new integrations:**
- **Slack/Discord bot** - Post blocked credentials to a channel
- **Dashboard** - Real-time visualization of proxy traffic
- **Metrics exporter** - Push to Prometheus/Grafana
- **CI integration** - Block builds if credentials leak in tests
- **IDE plugin** - Show SafeYOLO status in VS Code

## Questions?

Open an issue on GitHub or reach out to the maintainers.
