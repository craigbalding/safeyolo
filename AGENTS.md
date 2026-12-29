# SafeYOLO repository agents

This file governs agents working on the SafeYOLO repository. It complements,
and does not replace, the [sandbox baseline](docs/AGENTS.md) that SafeYOLO host
scripts stage into running agents.

Keep `/tmp` for small, throwaway files; use disk-backed storage for repositories
and large build or test artifacts, then clean them up.

## Security boundaries and operator policy

For policy implementation and review, follow the
[policy lifecycle contract](docs/policy-lifecycle.md). Distinguish durable
configuration, activated authority, decision-time expiry and live state.
Distinguish the agreed contract from remaining consumer migrations.

Follow the existing [security model](SECURITY.md#security-model): the host and
operator are trusted; agent code may be compromised. SafeYOLO enforces sandbox
isolation, explicit host mounts, mediated network access, agent identity,
authorization, and credential protection. Do not weaken those boundaries.
Within the operator-approved workspace and capabilities, support autonomous
coding, shell use, dependency installation, and guest administration. Guest
`sudo` is not host privilege. Writable mounts can contain real operator data;
isolation does not make destructive changes harmless.

Implementation authority does not include inventing operator policy. Before
coding and again when reviewing the diff, ask what the change newly forbids,
limits, hides, or makes harder. Check the requested outcome, existing security
requirements, evidenced technical constraints, and comparable implementations.
Do not treat a possible safety benefit as authority to impose a restriction.

If an additional policy choice is not required, leave it unimplemented. Surface
material suggestions as advisory: explain the benefit, behavioural cost, and
differences from existing implementations, and state that it was not applied.
Continue ordinary work without awaiting a response. If unsupported policy has
already become code, remove it and unnecessary compensating machinery during
self-review or independent review, before merge. Ask the operator only when
completing the requested work genuinely requires a new policy decision.

An actual vulnerability is not an optional policy suggestion. Identify the
concrete failure path and affected security property; fix an in-scope defect
and verify the repair. If repair needs additional scope or authority, report
the exposure promptly and ask for the specific decision needed. Do not silently
weaken a boundary or declare an unresolved material exposure acceptable under
the advisory rule.

## Scope and effort

For any change, use the brief and available context to answer:

1. Who needs to accomplish what, starting from what setup?
2. What is the smallest useful result, and what can wait?
3. How much effort is this worth before we reassess?

Ask the operator only about missing answers that would materially change the
scope or effort. Resolve routine implementation details independently. For
substantive changes, briefly state the scope and show the proposed user workflow
or resulting behaviour before implementation. Keep this proportional to the
change; it is not a mandatory questionnaire or approval step. Match implementation
and verification to the agreed effort, and flag material expansion early.

For changes to operator journeys, both the implementation owner and independent
reviewer must use the
[operator-ux skill](cli/src/safeyolo/agent_context/skills/operator-ux/SKILL.md)
to apply the [operator interaction contract](docs/operator-interaction-contract.md).
This applies to native Factory and message assignments. Follow the skill from
this checkout even if the harness does not select it automatically.

Before committing, apply this necessity checklist to the diff:

- State the concrete outcome separately from the implementation; added scope
  does not become a requirement merely because it appears in the diff.
- For each substantial addition, what behavior, user decision, or necessary
  evidence would be lost if it were removed? Remove blocks with no concrete answer.
- Can an existing mechanism or one authoritative explanation replace new
  scaffolding, speculative abstractions, or repeated instructions and inventories?
- Are new restrictions, guarantees, and tests required by that outcome, existing
  security requirements, or evidenced constraints? Preserve meaningful failure tests.

A blocking finding must name the changed block and a smaller sufficient alternative
that preserves correctness, security, compatibility, and essential instructions.
Keep style preferences and speculative savings advisory; do not demand extra scope.

## Naming

Prefer concrete, domain-specific names over abstract architectural names.

Use the most specific name that remains accurate. Do not introduce abstraction
merely because something may become more general later.

- Name things by their concrete purpose or behaviour. Use architectural labels
  only when they communicate a meaningful distinction.
- Prefer project/user vocabulary over implementation vocabulary.
- Prefer concrete nouns such as `agent`, `approval`, `policy`, `connection`,
  `credential`, `command`, `VM`, or `proxy` over generic nouns such as `entity`,
  `resource`, `component`, `object`, or `unit`.
- Prefer names that identify the specific action and its subject, such as
  `start_agent`, `approve_request`, or `execute_command`, over generic names such
  as `handle` or `process`.
- Treat names such as `manager`, `controller`, `provider`, `service`, `handler`,
  `engine`, `registry`, `gateway`, `orchestrator`, `coordinator`, and `factory` as
  warning signs. Use them only when the abstraction is real and the name explains
  a meaningful distinction.
- Do not generalise for hypothetical future implementations. If there is only
  an issue queue, call it `IssueQueue`, not `WorkItemSource`.
- Avoid multiple near-synonyms for the same concept. Once the project calls
  something an `approval`, do not casually introduce `authorization`, `consent`,
  `decision`, or `grant` for the same thing.
- Longer names are preferable to shorter ambiguous names.
- Names should make reasonable sense when seen without their surrounding
  package or class hierarchy.

For any proposed abstraction, ask:

> What meaningful distinction or contract does this abstraction express today?

If the answer is hypothetical, prefer the concrete name.

Be especially strict at user-facing boundaries: CLI commands, configuration
keys, API fields, event names, logs, error messages, UI labels, and documentation.
Internal abstractions must not leak into product vocabulary merely because they
exist in the implementation.

For user-visible names, ask:

> Would an operator naturally use this word when describing what they are trying to do?

If not, choose a more concrete term.

Apply this guidance when introducing or changing names. Do not expand unrelated
work into a naming cleanup.

## Roles

SafeYOLO keeps implementation and independent acceptance separate:

- For native Factory assignments, follow the selected snapshot's role contract.
  The maintained software contracts are in
  [backlog-native](docs/factories/backlog-native-adoption.md). Native actions
  use their named canonical mutations; do not add the message review loop below.
- If assigned `You are the issue owner for #123. Work it through to a
  reviewable PR.`, read and follow the
  [message issue-owner contract](docs/agent-roles/issue-owner.md) when that
  message workflow is selected.
- If assigned `You are the independent reviewer for #123 / PR #456. Review it
  under the repository reviewer contract.`, read and follow the
  [message independent-reviewer contract](docs/agent-roles/independent-reviewer.md)
  when that message workflow is selected.

Do not silently combine these roles for the same change. The GitHub issue and
its materially relevant discussion define the requested outcome and acceptance
criteria; the selected role contract defines how the agent works.

Existing repository documentation, [security boundaries](SECURITY.md), operator
instructions, and SafeYOLO sandbox instructions still apply. Identify the exact
branch and commit, and the PR when one exists, for work implemented or reviewed.

If a PR changes `docs/assurance-map.toml`, Lens must explain and sign off on
the map change before Relay may merge it. Follow the
[assurance map review procedure](docs/assurance.md#review-an-assurance-map-change).

## Technical writing

For releases and other multi-issue work, follow the
[issue-planning guide](docs/issue-planning.md). Keep acceptance evidence in
issues and comments. Use Project fields to show estimates and progress.

When filing or revising a work issue (through the browser form or
`gh issue create`), use the headings from
[.github/ISSUE_TEMPLATE/work.yml](.github/ISSUE_TEMPLATE/work.yml)
(`## Why now`, `## Outcome`, `## Acceptance`). Include `## Why now` only when
there is a concrete trigger, rework context, or explicit operator view worth
preserving publicly (for example, for future Dispatches); omit it for routine
plumbing and never pad it.

For README, quickstart, and onboarding work, use the
[readme-usability skill](cli/src/safeyolo/agent_context/skills/readme-usability/SKILL.md).
It includes a reference for SafeYOLO owner priorities.

Apply the project [technical-writing rule and lossless review
checklist](docs/technical-writing.md) to every authoritative prose change. Treat
factual contradictions, stale behavior, missing information, and changed
security claims as substantive corrections rather than style edits.

## Python changes

Apply the [Python defect-prevention rules](docs/DEVELOPERS.md#python-defect-prevention)
when implementing or reviewing Python. Reuse existing helpers, make exception
handling deliberate, and remove dead code without removing required behaviour.
Check scanner findings against the code; do not rewrite valid constructs merely
to silence an alert.

## Acceptance tooling

When a change needs a binary, put its source commit, the exact test command,
the result and where Lens can find the binary in the PR's **Verification**
section. Use the workers' shared path for a local build or the GitHub Actions
artifact link for a hosted build. Record the source commit and binary SHA-256
at build time. Keep that binary available for Lens; do not rebuild merely to
produce review evidence. For test-only changes, reuse the binary when its build
inputs still match and record the changed test's result. Follow
[review evidence](docs/DEVELOPERS.md#review-evidence) for the existing build and
test commands and the trusted factory check.

Any agent creating or revising an acceptance test that a person will perform
must use the [human-acceptance skill](cli/src/safeyolo/agent_context/skills/human-acceptance/SKILL.md)
before drafting the steps and check the finished test against it before handoff.

Use the [SafeYOLO acceptance graph](cli/src/safeyolo/agent_context/skills/safeyolo/references/graph/accept-safeyolo.yaml)
to select tools and environments for the behavior under review. Its annotations
explain how to obtain the tools and use them to create and run focused tests.
Use the [SafeYOLO acceptance tooling guidance](docs/DEVELOPERS.md#acceptance-tooling)
for the dependency inventories and focused Python complexity check. Factory
contracts define the responsibilities; this repository supplies its specific
tools, and the operator brief can bind their current resource locations.
SafeYOLO's [review-tool procedures](docs/DEVELOPERS.md#independent-review-tools)
and [repository publication bindings](docs/DEVELOPERS.md#repository-publication)
apply to both protocols. Native reusable responsibilities do not embed these
project-specific procedures.

## Coordination

Repository agents using Coord first follow their selected native or message
contract. The SafeYOLO
[low-chatter work-coordination](cli/src/safeyolo/agent_context/skills/safeyolo/references/coord.md)
guidance explains both entry points: native assignments use canonical mutations;
message assignments use only their declared replies. Targeted handoffs are
self-contained, and execution is silent between meaningful work transitions.
