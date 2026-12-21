# Selected Work context

Native Work can select an exact intended outcome, criterion set, constraints,
review profile and material inputs. Context is optional. Ordinary Work creation,
execution and acceptance remain available without a context selection.
`external_ref` remains an external ticket or case reference.

This document defines `safeyolo.record-set/v1` and
`safeyolo.work-context/v1`, with the `select_context` Work mutation and
`select_work_context` Model Context Protocol (MCP) tool. This is the selected-context
source interface for [#1830](https://github.com/craigbalding/safeyolo/issues/1830).
The first installable release and its platform qualification are listed in the
[domain adoption guide](coord-adoption.md#release-and-package-qualification).
Source review does not establish support in an older installed instance.

## Select or amend a request

On the owning host, use an existing instance and room. Put the agreed request
in a UTF-8 JSON file, for example `context.json`:

```json
{
  "schema": "safeyolo.record-set/v1",
  "records": [
    {
      "id": "intent",
      "type": "safeyolo.work-context/v1",
      "data": {
        "outcome": "Assess room availability for the selected date",
        "criteria": [
          {"id": "availability", "requirement": "Assess the selected room and date"}
        ],
        "constraints": ["Use the selected room"],
        "profile": {"local": "review"},
        "inputs": []
      }
    },
    {
      "id": "review",
      "type": "safeyolo.criterion-profile/v1",
      "data": {
        "rules": {
          "availability": {
            "rule": "Assess the selected room and date",
            "accepted": ["met", "not_met", "unverified"],
            "require_support": true
          }
        }
      }
    }
  ]
}
```

Read `coord work show --json` for the Work version, claim generation and
`context_generation`. Use 0 for context generation before any selection.
The following command selects the file's `intent` record in the `planning`
namespace. For a retained input, replace `--record-set context.json` with
`--set-digest DIGEST` and use the returned custody owner. Replace the example Work ID
and expectations with that read's values.

```sh
safeyolo coord work select-context backlog WORK_ID \
  --expected-version 2 --expected-generation 1 --expected-context-generation 0 \
  --record-set context.json --owner planning --record-id intent \
  --reason 'Select the agreed booking request' --operation-id booking-context-1 --json
```

The JSON result retains the selecting principal, reason and timestamp, exact
record bytes and reference. The command computes the digest and base64 encoding;
the operator does not transcribe them. A selection advances `context_generation`.
Current and historical Work reads also expose decoded `selected_context.data`
for inspection. That view is derived from the exact selected bytes.
To clear context explicitly, replace the three record options with `--clear true`.
Clearing also advances the generation and retains the author and reason.

The operator may select context. Before acceptance requirements exist, the Work
creator may also select it. Once requirements exist, their recorded amendment
authorities control context selection. An execution claim alone grants no
amendment authority. Select context on ordinary root Work; checks and challenges
retain the context of their exact subjects.

Selection does not reopen execution, change claims, start agents, grant access
or repeat external effects. It can make the current request unsatisfied.
Use the existing explicit continuation when further execution of completed Work
is selected. An amendment can also be reconciled against already retained
observations; reusing an observation does not transfer its approval.

## Exact identity and record meaning

A record reference is `{"owner":"planning","set":"sha256:…","id":"intent"}`.
`owner` names a retention/security namespace. It is not a producer identity or
proof of custody. `set` is SHA-256 of the exact decoded UTF-8 bytes, including
whitespace and final newline. The digest stays outside the hashed document.
There is no JSON normalization step. `id` selects one record in those bytes.
A digest proves byte identity, not truth, origin or reviewer independence.

The record set contains `schema` and a `records` array. Each record has a
nonempty, distinct `id`, a nonempty `type` and `data`. Use namespaced domain types.
The selected record must have type `safeyolo.work-context/v1`. Its data contains:

| Field | Role |
|---|---|
| `outcome` | The nonempty intended result. |
| `criteria` | Criterion objects with stable, distinct `id` and nonempty `requirement`. An empty list selects no criterion denominator. |
| `constraints` | Material constraints on the request; defaults to an empty list. |
| `profile` | Optional exact or local reference to the selected contract/review profile. Omission or null selects none. |
| `inputs` | Exact or local references to material relied-upon records; defaults to an empty list. |
| `dimensions` | Optional domain-selected fields such as room, date or observation window. Exact child contributions validate their declared dimensions against the child's authorized context. |

Keep routine progress notes outside this record. An authorized change to any
selected material uses a new selection generation. Stable criterion IDs let
readers compare revisions; they do not prevent an authorized amendment.

A local link is `{"local":"review"}`. It resolves to that ID in the containing
exact set and inherits the containing reference's owner and set digest. A missing
local target is invalid. An exact link uses all three reference fields. Its set
digest must contain 64 lowercase hexadecimal digits. Selection resolves an external
profile under current source access and shares available exact bytes with the Work room.
An unavailable profile remains an exact reference with unknown evaluation. When
custody becomes available, evaluation resolves that reference under the caller's
current source access. It never substitutes a weaker profile.
Other inputs remain references; evaluation resolves them at their owning authority.
Work-context reference
positions are `profile` and `inputs`. The [shared record component](coord-records.md)
also supports declared reference positions and opaque domain types.
Neither kind of reference confers access or execution authority.

The selected envelope is subject to the existing 32768-byte serialized review
record bound and 262144-byte Work mutation bound. The set envelope, individual
record envelope and context data reject unknown fields. Duplicate envelope or
context keys and duplicate record/criterion IDs are invalid. Other record types'
data stays opaque unless it uses a supported shared schema. No collector, reported author or custodian is inferred from
selection. Inline bytes have the receiving room's audience.

## Publication, review and acceptance

The Agent API accepts the existing room Work endpoint with
`action: "select_context"`, current Work/claim expectations,
`expected_context_generation`, `context`, `reason` and `operation_id`.
`context` is either null or
`{"reference":RecordRef,"record_set_base64":"…"}`. Omit `record_set_base64` to resolve
a retained exact set under current source-owner receive access. Selection shares
those resolved bytes with the Work room. The `context` field is required;
omission does not clear a selection. The MCP tool takes the same operands plus
`room_name`. Supplying an author or execution permission is invalid.

After any selection, publication, completion and acceptance decision requests
must supply the current `expected_context_generation`. Owning-host completion
and acceptance commands expose `--expected-context-generation`. Untouched
context-free Work can omit it. Clearing context still requires the generation.
The existing Work version, claim generation, output generation and requirements
version fences continue to apply.

Publications and exact review subjects retain a `context` binding with
`generation` and `reference`. The reference identifies the entire selected
record, including its profile and material inputs. Acceptance decisions retain
the same binding. Reviews of checks inherit their subject's binding. Read the
named immutable Work revision for the selected bytes and attribution.

When context changes, `acceptance_status.context` identifies the current request.
An earlier output makes its status pending with reason `context_changed`.
Earlier decisions remain attributable and become stale with that reason.
Old-context required reviews report `stale_context`. They cannot satisfy the
amended request, even if the output generation did not change. Historical output
and Work revision reads retain the earlier binding. No acceptance decision is
delivered for an output with the wrong context.

If publication or completion returns `stale selected context`, read current Work
and its exact context. Reconcile the retained result against that request before
submitting with the new expectation. Preserve the old artifact. Select explicit
continuation before any needed further execution of completed Work. A refreshed
expectation is a declaration of the basis used; it does not authorize an effect
or establish semantic sufficiency. A reviewer must assess that declaration.

Required reviews, deciders and independence remain controlled by native acceptance
requirements. A producer's summary, output label, omitted criterion, weaker
claimed profile or unsupported “not applicable” statement changes none of them.
The exact selected criteria and profile remain the review basis. Approved Factory
publication still regenerates template checks atomically and preserves explicit
checks and selected challenges. Direct Work uses the same context and acceptance
operations without a Factory configuration.

Choose an operation ID before selection. If the reply is lost, retry the same ID
and identical inputs. The retained receipt returns the original result, including
after restart or later amendments, while current room authority still applies.
Changed inputs with that ID conflict. A stale refusal commits no selection,
publication or completion. Reconcile an uncertain external effect before retrying
it; a native receipt does not provide exactly-once external execution.

## Assess criteria and present applicability

Select `safeyolo.criterion-profile/v1` through the context's `profile` to enable
structural evaluation. The profile's `rules` map must cover exactly the selected
criterion IDs. Each rule has a nonempty `rule` name and `accepted` dispositions.
Dispositions are `met`, `not_met`, `unverified` and `not_applicable`.
`require_support` defaults to false. An N/A disposition also needs the rule's
explicit nonempty `not_applicable` exclusion. The producer cannot replace these
selected rules with its own profile or omit required rows.

A research profile can accept an `unverified` finding supported by conflicting
sources. A procurement profile can require `met`. These choices govern whether
the delivered assessment fulfills the assignment; they do not relabel an
unsuccessful criterion as successful.

Publish an optional `assessment` through `publish_work_output`. It uses the same
`reference` and optional `record_set_base64` input as context selection. Omitted
bytes resolve retained custody under current source access. The selected record
type is `safeyolo.work-assessment/v1`. Its data contains:

| Field | Required meaning |
|---|---|
| `context`, `profile` | Exact references to the authorized selected context and profile. |
| `criteria` | One row per selected ID, with `id`, `disposition`, selected `rule`, nonempty `rationale`, optional `support` and `challenges` RecordLink arrays, and explicit `missing` material. Optional `reported_author` stays reported. |
| `contributions` | Optional exact child outputs with `id`, `criterion`, `output`, relevance `rationale`, `dimensions`, `portions` and `depends_on` contribution IDs. |
| `review` | Reported `disposition`: `complete`, `unresolved`, `blocked` or `escalated`. Optional `required_repairs`, `suggestions`, `repairs_attempted` and `budget_exhausted` remain attributable inputs. |

An exact child `output` contains `room_id`, `work_id`, `target_generation` and
`target_ref`. The Work owner validates current receive access, the exact retained
output and its context. Historical child generations remain usable. A rule can
select `current_contributions: true` when it needs the current child output and
context. A rule can also require named `contributions`, exact `dimensions`
and `disjoint` portions. Evaluation detects omitted or unavailable children,
changed generations, incompatible declared or authorized dimensions, overlapping
portions and circular justification. A delegation link or accepted child supplies
no satisfaction by itself. Dimensions are explicit domain metadata; the core
does not infer a room or date from prose.

The profile can select `premises` and require `require_consequences`,
`require_resolution` or `require_proceed_decision` for material premises and
questions. These requirements apply independently of the reported basis label.
Shared statement fields and dependency modes are defined
in [shared records](coord-records.md). A reliance decision leaves an assumption
assumed. Missing basis stays unspecified.

Record and contribution traversal default to 50 entries each. The profile may
select `max_records` and `max_contributions` from 1 to 200. Optional `max_repairs`
and `deadline_ms` bound reported repair effort and evaluation time. Exhaustion,
required repairs or an unresolved review prevents structural eligibility.
Suggestions alone do not. `independent_acceptance` requires the existing native
independent acceptance policy; a producer cannot assert independence.

On the owning host, inspect an existing selected Work without changing it.
Replace `WORK_ID` with the actual ID in the selected `backlog` room:

```sh
safeyolo coord work show backlog WORK_ID --applicability true
```

Use `--json` for the complete report. Agents use `read_work_applicability` with
`room_name` and `work_id`, or
`GET /api/coord/rooms/ROOM/work?work_id=ID&applicability=true`.
The report separates `accounted`, per-criterion domain outcomes, `eligible`,
present `applicability` and `acceptance_status`. Applicability is `current`,
`potentially_affected`, `unknown` or `domain_invalid`. Current means no declared
rule failed in this evaluation; `source_update_coverage` remains `unknown`
because there is no general external source watcher.

Publication retains a compact evaluation snapshot and authenticated output producer.
The current report includes child-generation states and bounded premise excerpts;
exact records retain the complete text. `findings_truncated` identifies a report
that exceeds 200 findings, without changing its unresolved or invalid result.
The current applicability read re-resolves required sources and exact child
outputs for its caller. An approval decision repeats that validation at the
native acceptance authority. Unavailable material cannot become a successful
empty read. Historical acceptance is separate from present applicability.

`native_rechecks` identifies selected check IDs, current expectations and the
next native operation. A completed required check uses `continue_work` under
the root's current amendment authority. Its requester alone cannot renew it.
Renewal makes review pending; the old answer cannot satisfy it. The retained
reviewer settles the new attempt with `answer_check`. New outputs use exact
generation review. Cancelled or stale required reviews report
`replacement_required` under the root's amendment authority. They do not suggest
continuing or answering a review of the wrong output or context.
These reads and hints never select a retry or repeat effects.

## Current limits

Selected bytes remain in Work revisions. [Shared immutable records](coord-records.md)
provide independent custody, exact resolution, indexes, enumeration and closure
export. Opaque domain profiles remain retainable without built-in criterion
evaluation. Domain meaning and evidence sufficiency belong to the selected
reviewer and domain consumer. The shared validator evaluates the supported
selected rules; it does not execute arbitrary profile code or judge truth.
The [domain adoption guide](coord-adoption.md) supplies runnable examples and
current release qualification. There is no general external source-change
watcher. Native acceptance, execution completion and present applicability remain
distinct.
