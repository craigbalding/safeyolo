# Selected Work context

Native Work can select an exact intended outcome, criterion set, constraints,
review profile and material inputs. Context is optional. Ordinary Work creation,
execution and acceptance remain available without a context selection.
`external_ref` remains an external ticket or case reference.

This document defines `safeyolo.record-set/v1` and
`safeyolo.work-context/v1`, with the `select_context` Work mutation and
`select_work_context` Model Context Protocol (MCP) tool. This is the selected-context
source interface for [#1830](https://github.com/craigbalding/safeyolo/issues/1830).
The first supported installable release remains pending. Source review does
not establish installed support.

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
      "type": "planning.review-profile/v1",
      "data": {"depth": "Review the relied-upon availability observations"}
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

Keep routine progress notes outside this record. An authorized change to any
selected material uses a new selection generation. Stable criterion IDs let
readers compare revisions; they do not prevent an authorized amendment.

A local link is `{"local":"review"}`. It resolves to that ID in the containing
exact set and inherits the containing reference's owner and set digest. A missing
local target is invalid. An exact link uses all three reference fields. Its set
digest must contain 64 lowercase hexadecimal digits. Context validation checks its shape and does not fetch external dependencies.
Use the shared record APIs to resolve them under current authority. Work-context reference
positions are `profile` and `inputs`. The [shared record component](coord-records.md)
also supports declared reference positions and opaque domain types.
Neither kind of reference confers access or execution authority.

The selected envelope is subject to the existing 32768-byte serialized review
record bound and 262144-byte Work mutation bound. The set envelope, individual
record envelope and context data reject unknown fields. Duplicate envelope or
context keys and duplicate record/criterion IDs are invalid. Other record types'
data stays opaque. No collector, reported author or custodian is inferred from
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

## Current limits

Selected bytes remain in Work revisions. [Shared immutable records](coord-records.md)
provide independent custody, exact resolution, indexes, enumeration and closure
export. Criterion disposition/closure evaluation and source-change watchers
remain separate work. The profile's domain meaning and evidence sufficiency
belong to the selected reviewer and domain consumer; selection does not execute profile
data as policy. Release, installed qualification and consumer adoption remain
separate work. Native acceptance, execution completion and present applicability
remain distinct.
