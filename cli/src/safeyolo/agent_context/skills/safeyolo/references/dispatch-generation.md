# Relay Dispatch generation

Use the Dispatch generator only for evidence-backed public editorial work.
Relay is the editor; generation writes repository Markdown and never deploys,
schedules, changes policy, creates an issue, or approves publication. The
separate host trigger delivers a canonical operator task; publication remains
an idempotent side lane that must never hold an issue claim or occupy Forge or
Lens.

## Final manifest path

1. Treat worker observations as leads and verify every material claim against
   authoritative public evidence.
2. Author the item independently with its final attribution and evidence. Raw
   candidate text, message IDs, coord sequences, envelopes, and transcripts
   never become publication copy.
3. Give the generator the final JSON manifest. It does not consume coord
   envelopes or perform candidate verification.

## Scheduled production and publication

`safeyolo coord dispatch-trigger ROOM --date YYYY-MM-DD` is the supported
noninteractive operator surface. It targets Relay, durably deduplicates the
explicit date, includes a weekly request on the configured weekday and the
previous month on each first day, and may legitimately produce nothing. Do
not add a generic scheduler to coord or bind this command to a Relay harness
session.

The default task requires this exact flow:

```text
Relay generates -> publication PR -> operator merges or approves -> CI -> Pages
```

Use a `dispatch/<date>` branch restricted to the documented source and
generated site paths:

- For **daily** editions (including a combined PR that includes a daily
  edition): open the PR, notify the operator with the PR link once validation
  passes, and **do not merge it**—leave the PR for the operator to click
  **Merge** on GitHub (even if the scheduled `TASK` envelope mentions
  `dispatch-publication`). If the operator asks for changes, edit
  `site/_sources/dispatch/*.json`, regenerate Markdown, and push to the same
  branch.
- For **standalone weekly or monthly** editions in manual mode: present the
  existing fixed `dispatch-publication` request with `publish`, `revise`, and
  `defer`, and merge only after the operator chooses `publish` (or let the
  operator merge directly on GitHub).

A delayed, revised, or closed publication PR never delays ordinary issue
delivery.

Only an operator may deliberately change the host command to
`--publication-mode automatic`, after separately provisioning narrow
Relay-only repository authority. That selects `Relay generates -> CI ->
Pages` through the same generator, validation, and Pages lane; it does not
create a second protocol or mint credentials. Manual publication remains
available for exceptions.

## Operator editorial interaction

Before drafting a substantive public item:

1. Check the actual PR diffs, code history, and any `## Why now` section on
   the linked GitHub issue(s) first. When the public issue already captures
   the real trigger, rework context, and any attributable operator view, draft
   directly from that public record without interrupting the operator.
2. When a standout change still lacks that context or needs operator judgment,
   tell the operator in normal language what SafeYOLO was trying to do, what
   happened, and why it may be interesting, then ask one focused question. Do
   not turn this into a questionnaire, writing assignment, or repeated draft
   loop.
3. Use the issue context and any operator response as source material and
   author one item. Attribute an opinion or trade-off to the operator only
   when the operator explicitly stated it. If the material is routine plumbing
   or not worth publishing, omit it instead of manufacturing a takeaway or
   hook.

Orient the resulting item around what SafeYOLO is doing and why before
introducing internal mechanisms. Keep evidence and attribution traceable
without making the prose read like an audit record.

## Editorial contract

- Inspect the actual PR diffs, linked issues, and code history before asking
  the operator for editorial context. Only ask the operator about human
  factors—motivation, surprises, rework decisions, and reader value—not facts
  already recorded in the repository.
- Name the real actor (for example, the SafeYOLO maintainer versus an operator)
  and lead with why the change exists before describing internal mechanisms.
- Group `shipped` items by theme.
- Use `lens_caught` only for actual independent Lens findings, with at least
  one code block in `body`, a mechanism explanation, a `lesson`, and public
  evidence.
- Use `body` block arrays (multiple short paragraphs, bullet lists, and code
  blocks in any section) plus inline `` `code` `` and `**bold**` so items are
  scannable instead of single-paragraph walls of text.
- Omit empty `worth_knowing` and `factory_pulse` sections. A fully quiet source
  emits no Dispatch.
- Use active sentences and short sections. Give each item one clear point.
  Keep each edition under three minutes.
- Write **SafeYOLO** in visible copy and `safeyolo` when naming the CLI.
  Preserve the literal spelling of commands, paths, and URLs.
- Omit `definitions` unless a term helps readers understand a SafeYOLO
  feature or mechanism. Explain terms such as Coord when needed. Leave common
  terms such as API and HTTPS out of the glossary.
- Link every material claim to public evidence. Put the best source first so
  the item title links to it. Keep any necessary supporting sources in the
  array. Match the declared evidence kind to its public URL shape and keep
  internal Coord provenance private.
- Use `relay_synthesis` for Relay's editorial work. The edition introduction
  supplies that credit and tells readers what Relay is sharing. Keep internal
  editorial process out of the introduction. Keep distinct credits such as
  independent Lens review.

Before asking for publication approval, preview the full edition and the
`/dispatch/` page at phone and desktop widths. The latest editions should be
readable directly on `/dispatch/`. Confirm that item titles are larger than
body text and open the intended source. Use the item template and writing
rules in the repository's `docs/dispatch-generation.md`.

Use the repository's strict public source and deterministic command documented
in `docs/dispatch-generation.md`. Daily, weekly, and monthly output share one
content model. Topic updates require a new semantic `state_key`; same-key copy
and evidence corrections are allowed when the material state is unchanged.

From the repository root, use the installed `safeyolo` executable:
`safeyolo dispatch generate SOURCE --output-root site`, then repeat it with
`--check` to verify bytes without writing. Replace `SOURCE` with the final public
JSON manifest. Run `safeyolo dispatch check-site` before the publication PR.
On a `dispatch/<date>` branch, pass `--publication-base REVISION` with the PR's
base commit to check the fixed content-path boundary. The generator
never invokes completion-note ingestion or renders private nominations.

The generator rejects obvious secrets, credentials, private coord identifiers,
raw completion trailers, host-private paths, and raw-reasoning labels. Relay
still owns claim verification and editorial judgment. Initial publication is a
separate manual operator-approved pull-request flow.
