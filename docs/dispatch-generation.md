# SafeYOLO Dispatch generation

The SafeYOLO Dispatch is a concise public engineering digest selected and
edited by Relay, SafeYOLO's coordinator. The generation command produces
repository Markdown only: it does not deploy, schedule, create issues, change
factory policy, or approve its own output. Scheduling, operator approval, CI,
and Pages deployment are separate plumbing described in
[Dispatch delivery and publication](dispatch-publication.md).

The intended reader understands ordinary software and security concepts and
may be new to SafeYOLO. Define a term only if it helps the reader understand a
SafeYOLO feature or mechanism. For example, a short definition of Coord can
help. Readers do not need glossary entries for API or HTTPS. Omit
`definitions` when the edition needs none. The renderer shows only definitions
that the edition uses.

## Generate and check output

Use an installed `safeyolo` executable on your command path. See
[installation](installation.md#install-and-start) if it is not installed.
Run generation from the SafeYOLO repository root, using the checked-in source
below or an independently edited public manifest. Generation needs neither a
running proxy nor Coord, operator credentials, Python, or network access.

Public editorial sources and generated Markdown live under:

```text
site/
  _sources/dispatch/2026-08-29.json
  dispatch/2026-08-29.md
  topics/coord.md
  snapshots/2026-W35.md
  snapshots/2026-08.md
```

Generate the dated Dispatch and topic output, then verify the same files without
writing:

```sh
safeyolo dispatch generate \
  site/_sources/dispatch/2026-08-29.json --output-root site
safeyolo dispatch generate \
  site/_sources/dispatch/2026-08-29.json --output-root site --check
```

The first command reports the generated paths, or reports that the output is
already current. The second reports `Dispatch output is current (2 files).`
Missing or stale output makes `--check` fail without writing. Invalid source,
unreadable input, unsafe paths and failed writes return a nonzero exit status.

Dates and content are explicit inputs; generation never reads the clock or
network. The same source produces identical bytes. Writes are atomic and
limited to fixed `dispatch/`, `snapshots/`, and `topics/` descendants. The
command rejects symlinked inputs, output-root symlinks, output symlinks, and
directory symlinks that escape the selected output root. Temporary files stay
beside their target and are atomically replaced. The command neither deletes
stale pages nor performs a publish.

The exercised source at
[`site/_sources/dispatch/2026-08-29.json`](../site/_sources/dispatch/2026-08-29.json)
generates a dated Dispatch and a current-state coord topic. Its claims link to
public issues, pull requests, exact-commit tests, and live-trial evidence.

## Operator editorial interaction

Before Relay drafts a substantive item, Relay first checks the pull request
diffs, code history, and any `## Why now` section on the linked GitHub
issue(s). When that public record already captures the trigger, rework context,
and any attributable operator view, Relay drafts directly without interrupting
the operator. When a standout change still lacks that context or needs operator
judgment, Relay gives the operator a short, normal-language account of what
SafeYOLO was trying to do, what happened, and why it may be interesting, then
asks one focused question—not a questionnaire, writing assignment, or request
to review repeated drafts. The issue context and any response become source
material for one authored item, or Relay omits the material if it is not worth
publishing.

The resulting item establishes what SafeYOLO is doing and why before it
introduces internal mechanisms. Public evidence and attribution remain
traceable without structuring the prose like an audit record. The introduction
tells readers that Relay shares notable SafeYOLO changes and why they matter.
Keep the internal drafting and verification process out of the introduction.

## Edit and preview the edition

- Follow the [technical writing rules](technical-writing.md). Use short,
  active sentences and visible breaks when the subject changes. Split a long
  item at a natural boundary when each part has its own point and source.
  Keep each edition under three minutes.
- Use **SafeYOLO** in visible wording. Keep the CLI name `safeyolo` and preserve
  command examples, paths, and link destinations.
- Lead the `evidence` array with the public source that best supports the item.
  The title links to that source. Additional source links appear on a
  `*Sources: ...*` line below the body blocks. The introduction credits Relay
  for the edition. An item adds an attribution line when it has a distinct
  credit, such as a Lens finding.
- Preview both `/dispatch/` and the individual edition at phone and desktop
  widths. Readers should see the latest full editions first on `/dispatch/`.
  Check that item titles are clearly larger than body text, that they go to
  the intended source, and that each edition still has its own link.

## Public content model

The strict JSON root contains:

- `version`, currently `1`;
- `period`, with `kind`, `start`, and `end`;
- optional `definitions`, a map of SafeYOLO-specific terms the reader needs;
- `sections`, in editorial order; and
- optional `topic_updates`.

One model covers a `daily` Dispatch, a Monday-through-Sunday `weekly` snapshot,
or a complete-calendar-month `monthly` snapshot. A source with no substantive
sections emits no Dispatch. Empty sections are invalid; omit them instead of
padding them.

Sections are:

1. `shipped` — every item has a theme, and related items render together rather
   than as a flat pull-request list;
2. `lens_caught` — every item is an independent Lens review finding with at
   least one code block in `body`, a mechanism explanation, a `lesson`, and
   public evidence;
3. `worth_knowing` — optional reusable tactics, platform surprises, or
   architecture lessons; and
4. `factory_pulse` — optional evidence-backed quantitative context, not a KPI
   quota.

Every item requires Relay-authored `title` and `body`, a precise `attribution`,
and at least one public evidence link. `body` is a non-empty array of ordered
blocks so items can use real structure instead of single-paragraph walls of
text:

- a string for a paragraph;
- `{"bullets": ["...", "..."]}` for a bullet list; and
- `{"language": "...", "code": "..."}` for a fenced code block (allowed in any
  section, and required at least once in `lens_caught`).

An item can contain up to 32 blocks. A bullet list must contain 1 through 24
entries. Each paragraph or bullet can contain up to 4,096 UTF-8 bytes. Each code
block can contain up to 8,192 UTF-8 bytes.

Authored prose fields (paragraphs, bullets, titles, themes, definitions,
lessons, and topic text; not evidence link labels) support safe inline
`` `code` ``, `**bold**`, and `*italic*`. All other Markdown and HTML syntax
stays escaped, authored URLs are rejected so only validated `evidence` records
become links, Liquid template expressions remain literal in the Jekyll site,
and pipes remain literal in prose and fenced snippets. Additional evidence
links render cleanly on a `*Sources: ...*` line below the body blocks.

Attribution distinguishes independent Lens review, Forge implementation
discovery, a pre-existing bug exposed by testing, infrastructure/environment
behavior, a factory-process observation, and Relay synthesis.

Use this shape for an item. Add `definitions` only if a SafeYOLO term needs an
explanation.

```json
{
  "theme": "Gateway access",
  "title": "Choose credentials for each endpoint",
  "body": [
    "The gateway identifies the endpoint before it chooses a credential.",
    {
      "bullets": [
        "**Endpoint key:** scheme, hostname, and port.",
        "**No-credential requests:** accepted even without an `Authorization` header."
      ]
    }
  ],
  "attribution": "relay_synthesis",
  "evidence": [
    {
      "kind": "pr",
      "label": "Endpoint selection",
      "url": "https://github.com/craigbalding/safeyolo/pull/2004"
    }
  ]
}
```

## The final manifest is the publication input

Private worker observations may nominate a topic for Relay to investigate.
They do not establish a public claim. Before generation, Relay independently
writes each claim and supports it with public evidence. The command consumes
only that final JSON manifest. Raw completion notes, coord envelopes,
transcripts, and other private text are neither copied nor cited, and they are
never generator inputs.

## Evidence and hygiene

Material claims accept public HTTPS evidence, including authoritative upstream
sources. Credentials, query data, malformed Markdown-breaking destinations,
private or noncanonical numeric addresses, and internal hostnames are rejected.
On GitHub, issue, pull-request, commit, document, and test evidence kinds must
match their URL shape. Relay remains responsible for establishing that each
public source is authoritative for its claim. Internal coord sequences may be
retained privately but are not public citations.

Generation rejects bounded-input violations, duplicate or unknown JSON keys,
malformed periods and section shapes, obvious credential/token/private-key
patterns, private coord identifiers or sequences, raw completion trailers,
host-private paths, and chain-of-thought or raw-reasoning labels. These checks
are a final obvious-leakage guard, not a substitute for Relay verifying and
editing every public claim.

## Material topic updates

A topic page is a current-state synthesis, not a concatenated archive. Each
topic update requires a stable slug, a `state_key` for the material current
state, current-state bullets, and public evidence.

Generated pages retain the state key in a machine-readable comment. Copy and
evidence corrections may keep the same key; a genuinely material state change
uses a new one. No topic entry in the source means no topic write.

Generated Markdown includes fixed Jekyll front matter and canonical
permalinks. `safeyolo dispatch check-site` regenerates every retained source
in memory and checks committed bytes, metadata, duplicate periods and paths,
obvious leaks, local and HTTPS links, and publication-branch path scope. The
check is mechanical; it does not judge Relay's prose or evidence quality.

From the same repository root, check the whole publication tree with:

```sh
safeyolo dispatch check-site --site-root site
```

Success reports `Dispatch site validation passed.` For a `dispatch/<date>`
branch, also use `--publication-base REVISION`, replacing `REVISION` with the
publication PR's base commit. The checker uses Git to reject changes outside the
fixed site content paths. It ignores links shown as inert examples in fenced
code or escaped prose; actual Markdown links still need valid destinations.
The publication and Pages workflows invoke this same checker before the
existing Jekyll build.
