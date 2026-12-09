# Use Coord for domain assessments

Coord retains optional exact context, records and assessments alongside native
Work. A domain consumer supplies its requirements, sources and judgment. Coord
owns custody, reference resolution, dependency traversal, execution claims and
native review/acceptance. A small context-free Work still needs none of these
records. A formal Factory configuration is optional.

The four [runnable examples](../examples/coord/assess.py) submit synthetic domain
inputs through `safeyolo-coord call`, the same native tool client used by Model
Context Protocol (MCP). They use no private database access, graph writer or
local acceptance engine. They create native Work and record acquisitions in
the selected room. They perform no booking, external research, setting change
or recurring observation. Those effects belong to the domain's authorized
executor; the examples assess retained descriptions of them.

## Availability and adoption prerequisites

These interfaces first ship in
[host-b356adec828bceeed9b12f3aec3abab12837d939](https://github.com/craigbalding/safeyolo/releases/tag/host-b356adec828bceeed9b12f3aec3abab12837d939).
Its source is `b356adec828bceeed9b12f3aec3abab12837d939`. The
[qualification below](#release-and-package-qualification) states the tested
platforms and remaining limits. Publication does not update an existing instance.
A source commit, development executable or passing fixture does not establish
support in an older installed instance.
Check the CLI, proxy and agent-side `safeyolo-coord` identities that the selected
instance actually runs. All three must implement the interfaces used below.
Do not upgrade a running instance merely to run an example.

| Interface | Versioned contract | Source milestone |
|---|---|---|
| Optional selected Work context | `safeyolo.work-context/v1` | [U1, PR #1948](https://github.com/craigbalding/safeyolo/pull/1948) |
| Custody, exact reads, query and export/import | `safeyolo.record-set/v1`, `safeyolo.record-export/v1` | [U2, PR #1949](https://github.com/craigbalding/safeyolo/pull/1949) |
| Selected criterion evaluation and applicability | `safeyolo.criterion-profile/v1`, `safeyolo.work-assessment/v1` | [U3, PR #1950](https://github.com/craigbalding/safeyolo/pull/1950) |

SafeYOLO is pre-v1. Update affected producers and consumers together to the
current contracts. There is no older-format adapter or dual-format adoption
path. Existing context-free Work is a current supported choice, not a legacy
format. The exact envelopes, optional fields, bounds and authority rules are in
[selected context](coord-context.md) and [shared records](coord-records.md).

## Prepare an authorized room

Use a separate room or disposable instance for these synthetic examples.
On the owning host, select the existing instance and two existing agent names.
The account must own that instance. Replace `INSTANCE_DIR`, `PRODUCER_NAME` and
`REVIEWER_NAME` before running these commands. The commands create `assessment-demo`
and grant both agents send and receive access; they do not start an agent or
change a Factory snapshot:

```sh
safeyolo --instance-dir INSTANCE_DIR coord room create assessment-demo
safeyolo --instance-dir INSTANCE_DIR coord grant assessment-demo PRODUCER_NAME receive send
safeyolo --instance-dir INSTANCE_DIR coord grant assessment-demo REVIEWER_NAME receive send
```

Use the agents' actual durable IDs from the selected instance's
`safeyolo --instance-dir INSTANCE_DIR agent list --json`. A name or an ID in
input JSON does not change the authenticated caller. The producer's process
must run in its own configured agent environment, and the reviewer must use
its separate environment. Keep the existing proxy and certificate settings.
Neither agent needs host credentials or another agent's token.

## Submit one bounded assessment

Inside the producer's configured agent, work from a readable checkout containing
`examples/coord`. The illustrative driver requires Python 3 and the installed
native `safeyolo-coord` on `PATH`; Python is not a SafeYOLO runtime dependency.
Replace `PRODUCER_ID` and `REVIEWER_ID` with the selected durable IDs. Choose a
readable `--run-id` for this example, or omit it to generate and retain one.
Choose a writable output directory. This example
uses the `assessment-demo` room prepared above:

```sh
python3 examples/coord/assess.py examples/coord/research.json \
  --room assessment-demo --producer-agent-id PRODUCER_ID \
  --reviewer-agent-id REVIEWER_ID --run-id research-example-1 \
  --output ./research-result
```

The program retains the inputs, selects their exact context/profile, publishes
the assessment, selects an independent exact-output check and completes
execution. It prints and saves `research-result/result.json`, containing the
Work and check IDs, exact record references, acquisition receipt and current
evaluation. `accounted` and `eligible` describe structural evaluation.
`acceptance_status.state` remains `pending` until the distinct reviewer answers
the selected check and decides acceptance. Completion does not supply that
decision.

Select another input file and another run ID for each domain:

| Input | Domain judgment and limits |
|---|---|
| [venue.json](../examples/coord/venue.json) | Availability and cost are exact child outputs for Cedar on 2026-12-10. The selected rule checks the same room/date and disjoint contributions. Capacity stays assumed. The synthetic quote has a deliberately distant expiry, 2100-01-01 UTC; real consumers supply the actual quote expiry. No procurement permission follows. |
| [research.json](../examples/coord/research.json) | Contradictory reported sources support an `unverified` domain outcome. Unknown sample comparability has consequences, a resolution condition and a reported decision to deliver the inconclusive finding. That missing future answer is not missing evidence for the narrower assignment to assess the available reports. |
| [operations.json](../examples/coord/operations.json) | Intent, one attempted change, unread response, separate effect observation and remaining adoption verification are different records. The assignment is reconciliation. Its completion does not assert dependent application adoption or authorize another change. |
| [monitoring.json](../examples/coord/monitoring.json) | The standing intent supports one explicit 08:00–09:00 UTC observation window. A retained 09:00–10:00 context describes a possible next window. Retaining it creates no schedule or execution. All observations are synthetic. |

The venue example uses separate child Work identities and exact output
generations. For simplicity the same producer handles both contributions.
Another worker requires an explicit assignment and its own authority. The
parent validator checks actual child context; a producer cannot make a Birch
or different-date result relevant merely by labeling it Cedar. The domain
reviewer still decides whether the evidence is sufficient.

## Review through the supported interfaces

Give the reviewer the room, `work_id`, `check_id` and exact assessment reference
from `result.json`. Inside the reviewer's configured agent, use native tools
through MCP or the equivalent `safeyolo-coord call TOOL < request.json`.
Each request file is a JSON object with `room_name: "assessment-demo"` and the
operands from the [native Work reference](coord-reference.md#claim-durable-work).

1. `read_work` reads the root and its exact selected context. Use
   `read_work_applicability` to separate coverage, domain outcomes, eligibility,
   present applicability and selected review obligations.
2. `read_record` resolves an exact assessment or source. `export_records` with
   `roots: [ASSESSMENT_REFERENCE]` returns the bounded dependency closure.
   Inspect `complete` and every `gaps` entry. Unknown or inaccessible material
   cannot be treated as an empty successful result. Native query/export replaces
   consumer graph traversal.
3. Read the selected check, then `claim_work` with its current version and claim
   generation. Independently assess the exact output and sources. Settle that
   check with `answer_check`: `approve`, `reject` or `abstain`, an honest summary,
   evidence references when needed and an operation ID chosen before writing.
4. Read current root Work, then `decide_work_acceptance` using its current Work,
   claim, context, target and requirements versions. Apply the authorized domain
   rules. A check answer is separate from the acceptance decision.

The example's reported `review.disposition: "complete"` is producer input.
It cannot answer the native check or establish independence. Native acceptance
can accept a well-supported inconclusive research delivery while its domain
criterion remains `unverified`. A missing required contribution or unsupported
N/A disposition cannot evade the selected rules.

On the owning host, replace `WORK_ID` with the returned ID to inspect the same
result without changing it:

```sh
safeyolo --instance-dir INSTANCE_DIR coord work show assessment-demo WORK_ID \
  --applicability true
```

Use `--json` for the complete structured report. Its source-update coverage
remains `unknown`: there is no general external source watcher. Reported authors
remain reported; custody receipts identify the authenticated submitter. Byte
identity proves neither truth nor independent review.

## Reconcile interruption and select future execution

The driver writes one `pending-request.json` before each native call and removes
it only after a successful response. If the driver fails, preserve that file
and the input. It contains the original tool and operands, including the
operation ID for a mutation. It contains no token. Resolve the actual original
operation before starting another run:

- For custody, `read_record_operation` with the original operation ID recovers
  a committed acquisition while current read authority permits. Receipt
  enumeration can discover retained-but-unpublished acquisitions.
- For Work, read its current content and immutable revisions. Replaying a
  mutation uses the original tool, operation ID and identical operands under
  current authority. A stale refusal requires reconciliation, not substituted
  expectations presented as the old basis.
- An unread external effect response belongs to that effect's owner. Inspect
  its operation or actual state before any possible repeat. Native custody
  receipts do not provide exactly-once external execution. The operations
  example never executes a replacement change.

For monitoring, the authorized context-amendment authority can select the
retained `next-window` record using the same owner/set and its different record
ID. Use `select_work_context` with current Work/claim/context expectations and
a reason. The Work remains done; earlier output and approval stay bound to the
first window. Present acceptance becomes pending with `context_changed`.
Read the exact new request and select `continue_work` explicitly when further
execution is authorized. The retained producer reuses the active claim, captures
new observations, publishes a new assessment and completes execution. Select a
new exact-output review through native requirements; an old-window check cannot
satisfy the new request. An approved Factory instead regenerates its template
check atomically at publication. Do not create a duplicate manual check there.

## Release and package qualification

The first release above supplies production Linux AMD64, Linux ARM64 and Apple
Silicon macOS packages from one independently reviewed source. The Linux
packages require glibc 2.39 or later; the macOS package requires macOS 26.0 or
later. Use the [installation guidance](installation.md) and the release's
checksums. Source acceptance, public acquisition, installed behavior and an
instance upgrade are separate results.

All four installed domain examples passed independent review on
[Linux ARM64](https://github.com/craigbalding/safeyolo/issues/1830#issuecomment-7546313448),
[Linux AMD64 with glibc 2.39](https://github.com/craigbalding/safeyolo/issues/1830#issuecomment-7548471568)
and [macOS 26.6.2](https://github.com/craigbalding/safeyolo/issues/1830#issuecomment-7547148054).
The exact minimum macOS 26.0 remains untested. These results cover the installed
CLI, proxy and native Coord client; they do not qualify Windows/WSL, agent guest
launch or a live factory upgrade. Current public acquisition and runtime
qualification are recorded separately on [#1830](https://github.com/craigbalding/safeyolo/issues/1830).

For a qualification result, record the release tag, source commit, package
digest, target/profile and identities of the executables actually installed.
Reuse matching package and domain proof; publication alone does not require
repeating the four scenarios on every platform.

For automated qualification in a Linux checkout, install the normal repository
test dependencies. Select a verified unpacked host bundle and the pinned NATS
binary. The paths must be readable by the test account and the scratch parent
must be writable. This command installs the bundle into disposable instances
and runs all four domain examples against their installed CLI/proxy/Coord
paths; it does not upgrade the selected running instance:

```sh
SAFEYOLO_NATIVE_BUNDLE=/absolute/path/to/verified-unpacked-bundle \
SAFEYOLO_COORD_NATS_BINARY=/absolute/path/to/nats-server \
python -m pytest -q tests/proxy_contracts/test_native_coord_adoption.py \
  -k domain_example --basetemp=/absolute/path/to/disposable-scratch
```

For source-only iteration, omit `SAFEYOLO_NATIVE_BUNDLE` and set
`SAFEYOLO_NATIVE_ARTIFACTS`, `SAFEYOLO_RUST_PROXY` and `SAFEYOLO_BUILD_PROFILE`
to the matching development binaries. This selects the existing lightweight
real-NATS source fixture and needs no Rust compilation for example/test edits.
It is a different result from packaged installation.

Reuse the [maintained host package producer](../scripts/build_host_packages.sh)
and [installation guidance](installation.md) for platform prerequisites and the
supported matrix. The Linux fixture does not qualify macOS, Windows/WSL,
another architecture, a public download, agent guest launch or a live factory
upgrade. A publication or protected installed operation that is still needed
remains an explicit release-owner or authorized-executor step.
