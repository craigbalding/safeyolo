# Shared immutable records

Coord can retain records independently of Work. Records can support several
Works or have no Work. The maintained Rust library is `safeyolo-records`.
Its SQLite adapter shares the instance's Coord transaction and operation
ledger. The CLI, Agent API and Model Context Protocol (MCP) use that adapter.
The source interfaces are `safeyolo.record-set/v1` and
`safeyolo.record-export/v1`. The first installable release and its platform
qualification are listed in the
[domain adoption guide](coord-adoption.md#release-and-package-qualification).
Source support does not establish support in an older installed instance.
The [domain adoption guide](coord-adoption.md) combines custody, exact Work
contributions and independent assessment through runnable native-client examples.

## Retain and recover

On the host, use the account that owns the selected instance and an existing
room. These commands use the default instance. Supply `--instance-dir PATH`
before `coord` to select another root. Agents use authenticated MCP tools or
the Agent API; they do not need host credentials.

Save these exact UTF-8 bytes as `observations.json` in your working directory:

~~~json
{
  "schema": "safeyolo.record-set/v1",
  "records": [
    {
      "id": "availability",
      "type": "safeyolo.observation/v1",
      "data": {
        "text": "The venue reported availability for the selected date.",
        "reported_author": "Venue contact",
        "basis": []
      }
    }
  ]
}
~~~

In an existing `planning` room, retain the file:

~~~sh
safeyolo coord records retain planning observations.json --json > acquisition.json
~~~

The result contains a `receipt`, `operation_id` and canonical `room_id`.
`receipt.owner` is that custody namespace, not the submitting agent.
The command generates an operation ID when omitted. For scripted retries,
choose `--operation-id ID` before writing. Retention commits the exact bytes,
acquisition and operation receipt atomically. It creates no Work or publication.

If a response is lost, use the original ID with
`safeyolo coord records operation planning ORIGINAL_ID --json`. The submitting
principal can recover that receipt while it has receive access to every
retained owner. Alternatively, retry the same write with its original ID and
identical operands while current write access remains valid. Changed operands
conflict. List `--kind receipts` to discover acquisitions, including their
original operation IDs, after losing local output.

The receipt identifies the authenticated submitter, custody collector service,
instance and collector principal. The data's `reported_author` remains a claim.
Equal bytes can share storage while different operation IDs retain distinct
acquisition events. A Work claim is not the writer capability: current room
`send` and `receive` permit retention. Losing a claim does not erase facts or
prevent authorized finalization. Removing `send` prevents new writes and write
replay; current receive access can still recover an existing receipt. Revoking
receive also prevents reads. No receipt bypasses revocation.

## Exact identity and reference positions

A reference is `{"owner":"ROOM_ID","set":"sha256:DIGEST","id":"availability"}`.
The digest binds exact decoded bytes, including whitespace and final newline.
There is no JSON normalization. The digest is outside the hashed body.
The record ID selects one record in the set. References confer no access,
truth, freshness, reviewer independence or execution permission.

Each set has a `records` array with distinct nonempty IDs, nonempty `type`
and `data`. Optional set fields are `annotations` and `reference_schemas`.
Optional record fields are `references` and `supersedes`. A typed reference is
`{"relation":"depends_on","target":RecordLink}`. A supersession entry is a
RecordLink and produces the `supersedes` relation. A RecordLink is an exact
reference or `{"local":"ID"}`. Local references resolve within the containing
owner and exact set; missing local IDs are invalid. Cycles and supersession
forks are valid. No timestamp or index selects a universal latest truth.

Optional shared types are `safeyolo.intent/v1`, `safeyolo.criterion/v1`,
`safeyolo.source/v1`, `safeyolo.observation/v1`, `safeyolo.claim/v1`,
`safeyolo.assumption/v1`, `safeyolo.question/v1`, `safeyolo.decision/v1`
and `safeyolo.assessment/v1`. Their data has nonempty `text`, optional
`reported_author` and a `basis` array of RecordLinks, which defaults to empty.
Optional `basis_kind` is `observed`, `reported`, `inferred` or `assumed`.
Omission stays unspecified. `material`, `consequences`, `resolution_condition`,
`resolution`, `proceed_decision` and `used_by` describe material reliance and
unanswered questions. `resolution` and `proceed_decision` are RecordLinks;
`used_by` is a RecordLink array. A proceed decision does not change the basis
or resolve a question. Custody receipts identify authenticated submitters;
reported authors remain reported.

Optional `dependencies` contain `reference`, a JSON Pointer `part` (empty for
the whole record), and `mode`: `historical` (default), `current` or
`freshness_bound`. Current uses name a `selection` RecordLink that must appear
in the authorized Work context inputs. Freshness-bound uses also require
`expires_at_ms`. Expiry invalidates that declared use, not historical
observations. A retained supersession identifies a potentially affected
current use without inventing a domain verdict. An absent current-selection
input is unknown.
These types carry statements. They do not establish criterion closure or a
domain verdict. Selected Work context uses its
[own fields and authority](coord-context.md).

For domain-specific data, declare exact reference positions, for example:

~~~json
"reference_schemas": {
  "research.finding/v1": [
    {"pointer":"/sources/*","relation":"source"}
  ]
}
~~~

Pointers follow JSON Pointer escaping. A final `/*` selects array members.
A missing or null position selects no references. A present non-array at a
wildcard position is invalid. An empty declaration explicitly declares no
references in that type's data. Built-in positions include shared statement
basis, resolution, proceed decision, used-by and dependency links, and `/profile`,
`/inputs/*` for Work context. A dependency's `part` is indexed as the relation
`uses:POINTER`. Criterion profiles index their premises; Work assessments index
their exact context/profile and supporting/challenging records. Built-in declarations
cannot be replaced. Envelope references and supersessions are always indexed.
Unknown opaque types remain retainable; without a declaration their data's
reference indexing is explicitly incomplete. The library never guesses
references from similar field names.

## Read, query and export

Use the returned owner and set for exact reads:
`coord records show ROOM OWNER SET --json` returns exact base64 bytes;
`coord records record ROOM OWNER SET RECORD_ID --json` returns a parsed record.
`coord records receipt ROOM RECEIPT_ID --json` returns one acquisition.
Every owner is checked against current room access. Inline Work bytes have
the receiving room's audience.

`coord records list planning --kind receipts --unpublished true --json`
discovers acquisitions without a recorded supported Work reference publication.
Kinds `sets`, `records` and `receipts` enumerate the selected room. Use
`--type TYPE` for record enumeration. Graph kinds `references`, `dependents`,
`supersedes` and `revisions` require `--reference FILE`, containing one exact
reference. Use `--relation TYPE` with references or dependents to filter typed
edges. Reverse queries cover the caller's authorized owners.

Use graph kind `affected` with `--changed-parts '["/price"]'` to find uses of a
changed source part. Supply its exact reference through `--reference FILE`.
The same API query uses `changed_parts: ["/price"]`. Omission selects the whole
source. Ancestor and descendant pointers overlap; sibling parts do not.
Generic links without a part conservatively identify potentially affected
uses. Results are hints for domain review. An empty filtered page can have a
`next_after` cursor; continue until enumeration is complete. Unknown reference
schemas and missing dependencies retain their coverage flags. Update-feed
coverage remains unknown. Use [Work applicability](coord-context.md#assess-criteria-and-present-applicability)
to inspect a selected assessment and route its existing native rechecks.

Pages default to 50 items, with an explicit range of 1–200. Continue with
`--after` set to `next_after`. A snapshot excludes subsequent acquisitions
and freezes the unpublished selection. Cursors are bound to the caller,
query and effective access generations. Recheck access on every page; changed
access requires a fresh query. Private sequence positions, hidden nodes,
hidden reverse edges and hidden counts are not returned.

`enumeration_complete` means no further page in that snapshot.
`reference_index_complete` reports schema coverage.
`resolution_complete` reports whether indexed references from that view resolve
within it. An empty page can therefore have incomplete indexing or resolution.
Unavailable targets are omitted from graph edges. Their exact declared
references remain inspectable in authorized source bytes.

For closure export, put an array of exact root references in `roots.json`.
Run `safeyolo coord records export planning roots.json --json > closure.json`.
Defaults bound the manifest to 50 sets, 1048576 bytes and 200 acquisition
receipts; options are `--max-sets`, `--max-bytes`, `--max-receipts`. Maximums are
200 sets, 4194304 bytes and 200 receipts. Set bytes are capped at 262144.
Oversized manifests fail clearly instead of exceeding the selected bound.

The closure follows references from every record in each included exact set.
It preserves exact bytes and acquisition receipts. `gaps` identifies `missing`,
`unavailable`, `unindexed_type`, `set_limit`, `byte_limit` and `receipt_limit`
dependencies. Inaccessible roots are refused. An unavailable dependency
reference comes from already visible source bytes; it does not disclose
whether a hidden target exists. `complete` requires no gaps. This is structural
closure, not evidence sufficiency, present applicability or acceptance.

## Work publication and import

Retain, publish and explicitly complete are separate operations. Work context
selection can use `--set-digest DIGEST --owner OWNER --record-id ID` instead of
`--record-set FILE`. The source owner requires receive access; successful
selection explicitly shares the resolved bytes with the Work room. The
selected snapshot stays in immutable Work revisions and keeps the existing
selection authority and context fences.

An owned Work output can publish
`target_ref: "coord-record-set://OWNER/sha256:DIGEST"`. Publication checks
current source access and existing custody. It records that exact use without
relabeling the original collector or submitter. A replacement publisher remains
the output producer; original acquisition attribution remains in the receipts.
Supported context/output publication records the acquisitions present at publication.
A later acquisition of the same bytes remains unpublished until explicitly used. Arbitrary external links are not interpreted as record
publications. Completion and native independent acceptance still use their
existing operations.

To import `closure.json`, use
`safeyolo coord records import planning closure.json --operation-id restore-1 --json`.
All exact owner namespaces must already exist locally, and every owner needs
current send and receive. Import does not remap namespaces. It verifies
digests and receipt/set bindings, retains original receipts verbatim under
`reported_acquisitions`, and creates distinct authenticated local import
acquisitions. Imported source attribution is reported; an unsigned archive
cannot authenticate a former collector. A retained local original receipt
keeps its existing assurance. Import does not create Work, claims, authorship,
independent review, acceptance or an external effect. Repeating the original
import operation returns its receipt without another acquisition.

The owning operator can run `coord records rebuild ROOM` to reconstruct all
record indexes from canonical bytes. Indexes do not supply acceptance authority.
Export/import rebuilds affected indexes deterministically. SQLite backup and
restore of the complete owning Coord store preserves canonical local receipts,
operation recovery and room identities; an export import is a new acquisition,
not an assertion that the importer observed the original event.

## API and implementation limits

The Agent API uses `POST /api/coord/rooms/ROOM/records` with an explicit `action`.
MCP tools add `room_name` and use the same fields:

| Action | MCP tool | Additional operands |
|---|---|---|
| `retain` | `retain_record_set` | `record_set_base64`, `operation_id` |
| `read_operation` | `read_record_operation` | `operation_id` |
| `read_receipt` | `read_record_receipt` | `receipt_id` |
| `read_set` | `read_record_set` | `owner`, `set` |
| `read_record` | `read_record` | `reference` |
| `query` | `query_records` | Optional `query` object |
| `export` | `export_records` | `roots`, optional `limits` |
| `import` | `import_records` | `export`, `operation_id` |

Query fields are `kind`, `reference`, `record_type`, `relation`, `unpublished`,
`changed_parts`, `after` and `limit`. API bodies are bounded to 8388608 bytes. The local operator
also has action `rebuild` with `operation_id`. The library adapter requires
an authenticated View supplied by its caller and a transaction containing both
retention and the caller's operation receipt. It is not a standalone
authentication system.

Snapshots are local query projections. They contain no Work or authority;
restoring only canonical sets without snapshots invalidates old cursors.
There is no source watcher, universal latest result, semantic judgment or
automatic retry of external effects. Selected criterion evaluation and native
recheck routing use [the Work owner](coord-context.md). Release qualification
and installed adoption remain separate.
