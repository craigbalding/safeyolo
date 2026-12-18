# When policy takes effect

This is the policy activation contract for SafeYOLO development and review.
[Epic #2096](https://github.com/craigbalding/safeyolo/issues/2096) records the
operator decisions and implementation owners. Some consumers are still being
migrated. The [transition guidance](#consumer-migration-and-guidance) identifies
those limits; this contract does not establish integrated or installed proof.

## Four kinds of state

| State | Meaning and owner |
|---|---|
| Durable configuration | The operator's saved policy document and its configured dependencies. Saving records intent. It does not establish runtime authority. |
| Published policy | The last successfully activated policy generation. The proxy prepares and publishes this generation. Runtime consumers use its permissions, identities, definitions and derived configuration. |
| Time rules | Deadlines already declared in the published generation. The evaluator applies them at decision time without waiting for another activation. |
| Live state | Current run identity, room membership, federation trust, credential availability, budgets, reservations and consumption. Their existing owners continue to check them. Publication does not freeze these facts. |

A generation means one coherent activated policy revision, not a new public
identifier or response format. Policy is authoritative only together with the
live checks required for the operation.

## Save, detect and activate

An operator selects the instance and saves an edit. SafeYOLO owns change
detection, validation, compilation and atomic publication. This includes direct
file edits. A caller that deliberately applies a candidate uses the existing
policy transaction and activation path. Reading policy or completing an
unchanged transaction must not activate unrelated saved edits.

The command-line interface (CLI) and Admin application programming interface
(API) must distinguish these meanings wherever relevant:

| State | What the operator can conclude |
|---|---|
| Saved | The edit is durable. It may differ from the running generation. |
| Pending | SafeYOLO has not successfully activated the saved edit. Runtime authority still comes from the previous generation. |
| Active | Validation, compilation and publication succeeded. Subsequent authorization uses the new generation at its existing checks. |
| Failed | Detection, validation, compilation or publication failed. SafeYOLO must expose the failure. The last working generation remains in force. |

These are lifecycle meanings, not a promise that every interface has a field
with one of these four values. An unavailable status read establishes neither
activation nor failure. Use the existing saved-versus-active diagnostics to
inspect the selected instance; a saved-policy fallback is not active-state
evidence. See [check, show and apply](installation.md#check-show-and-apply).

Prepare the complete candidate before publishing it. Policy, grant views and
derived configuration must remain consistent through reload and rollback.
Readers must not combine permissions from one generation with definitions
from another. A rejected candidate leaves all of the last working generation
in force, including permissions that the invalid edit attempted to remove.
Correct the saved candidate and verify successful activation to apply that
removal. There is no millisecond propagation promise for edits, approvals or
ad hoc removals.

On startup, validate and prepare policy before serving requests or reporting
readiness. Startup cannot rely on a previous process's working generation to
accept an invalid saved policy.

## Expiry and unplanned edits

At or after a declared deadline, the corresponding permission or restriction
no longer applies. Evaluate normal precedence with the remaining rules. Expiry
does not necessarily mean denial: the remaining policy determines the result.
A stopped watcher, an unavailable source file or delayed cleanup must not
extend the deadline. The caller supplies decision time; the policy evaluator
does not acquire a clock or read the filesystem.

For example, consider one selected instance with generation G1 active. G1
permits an agent to use a host until 14:00 UTC. These labels illustrate the
contract; they are not CLI output or instructions to change a live instance.

| Time or event | Saved and active state | Authorization result |
|---|---|---|
| Before 13:00 | G1 is active and contains the 14:00 deadline. | The permission can apply, subject to the other required checks. |
| At 13:00, the operator unexpectedly removes that permission and saves the file. | The removal is saved and pending. G1 remains active. | Saving alone does not revoke the permission. |
| Validation rejects the edited file. | Activation failed. G1 remains active, including the permission the edit tried to remove. | The failed removal must be visible. It does not change current authority. |
| At 14:00, the watcher is still stopped or the file is unavailable. | No replacement generation has been activated. | G1's temporary permission no longer applies. Evaluate the remaining rules. |
| The operator corrects the saved edit and activation succeeds. | The removal becomes part of active generation G2. | Later checks use G2. A successful activation before 14:00 would instead have removed the permission at that earlier boundary. |

The known deadline needs no new edit. The unplanned removal needs successful
activation. Neither case reverses an effect already admitted.

## Revocation, waits and recovery

Revocation applies prospectively at the existing authorization points. After
an existing wait, reauthorize against the then-active generation before the
next protected action or disclosure. Keep current run and target identity,
room membership, federation trust, credential, budget, reservation and
consumption checks. A policy snapshot does not replace these live checks.

Preserve each operation's explicit termination rules and previously admitted
effects. For example, an admitted opaque tunnel can continue, while desktop
preview streams have their own disconnection rule. Policy activation does not
add universal cancellation, synchronization on every request or recurring
human approval. See [delegated revocation](delegated-approvals.md#change-revoke-and-recover)
and [support recovery](peer-support.md#recover-an-uncertain-result).

Keep durable edit conflict checks, candidate validation, receipts and recovery.
A saved receipt can establish that a previous effect committed. It does not
grant current access, renew a lifetime or authorize replay. After a lost
response, inspect the original operation and current authority through its
existing owner before retrying an uncertain effect.

## Permitted source readers

Source access belongs at these boundaries:

- Startup validation and the central change detector can read saved policy
  and its dependencies to prepare a candidate.
- Deliberate mutations can read and lock their target document for conflict
  checks, validation, persistence and recovery.
- Offline validation and explicit saved-versus-active diagnostics can read
  source for their stated purpose.

Ordinary runtime authorization, including background authorization, must not
read, hash, lock, parse or compile saved policy. Checking whether bytes changed
is still policy-file access. A read-only authorization path must not enter a
write transaction as a way to refresh permission. Live operational evidence
and real persistence work remain separate from authorization accounting.

Reuse the existing runtime publication and rollback path. Give each consumer
the smallest published view it needs. Do not add a second cache, per-consumer
watcher or whole-runtime dependency to an unrelated library. Keep the evaluator
independent of runtime, clock acquisition and filesystem. Standalone Coord
remains independent of the proxy runtime. The [runtime access guidance](DEVELOPERS.md#published-policy-access-for-runtime-consumers)
describes the current interfaces.

## Consumer migration and guidance

The contract above is the agreed final behavior. Current source still has
saved-policy authorization paths. A child's acceptance covers that child's
scope; it does not prove that every consumer or installed instance follows
this contract. The following existing owners must reconcile their affected
guidance with their implementation:

| Current passage or source boundary | Existing implementation owner and final wording |
|---|---|
| [Delegated approval results](delegated-approvals.md#receive-a-private-approval-result) describes decisions and deferral checked against both active and saved authority before watcher activation. The `saved_policy` helper in `proxy/src/approvals/pending.rs` implements that extra source read. | [#2105](https://github.com/craigbalding/safeyolo/issues/2105), [PR #2126](https://github.com/craigbalding/safeyolo/pull/2126): approval views, decisions, challenges and operator actions use activated authority. Keep persistence failures and receipt recovery separate from eligibility. |
| [Pending approval state](operator-guide.md#inspect-a-pending-approval) describes policy changes that supersede old authority. [Expiring access](operator-guide.md#extend-expiring-access) describes delegated grant renewal. Gateway authorization uses the published policy and grant view; `check_grant_matching` in `proxy/src/grants.rs` reserves from that view without reading saved policy. | [#2104](https://github.com/craigbalding/safeyolo/issues/2104), [PR #2125](https://github.com/craigbalding/safeyolo/pull/2125), integrated active grant views and reservations. #2105 still owns approval eligibility wording. Saved edits do not change gateway authority until successful activation; deadline and live consumption checks still apply. |
| [Support change and revocation](peer-support.md#narrow-or-revoke) uses activated policy after setup, launch and guest-control waits and before disclosure. Support discovery, metadata, diagnostics and receipt reads use the active generation. | [#2106](https://github.com/craigbalding/safeyolo/issues/2106) covers these active permission checks and the shared authority reports. Live identity, trust and expiry checks still apply. Deliberate edits retain saved-document conflict checks; explicit saved-state inspection retains source access. |

Each implementation change must replace its transition wording when the new
behavior is integrated. [#2111](https://github.com/craigbalding/safeyolo/issues/2111)
owns final reconciliation of the contract, developer guidance and remaining
direct or indirect source readers.

## Regression expectations and ownership

| Responsibility | Required evidence and existing owner |
|---|---|
| Detection | The central watcher discovers direct replacements, edits with unchanged timestamps, list-only changes, feeds and catalogues. Unchanged idle cycles do not compile policy. Missing or malformed inputs leave the prior generation active and failure visible. Persistent errors remain paced; time-driven work continues. [#2101](https://github.com/craigbalding/safeyolo/issues/2101) owns these checks. |
| Publication | The runtime publication owner prepares a coherent candidate and publishes it atomically. Cover successful activation, rejection, startup failure, rollback and concurrent readers. Each migrating child covers its consumer; #2104 includes policy/grant coherence and no unrelated activation by an unchanged transaction. |
| Expiry | The policy evaluator and each permission owner enforce declared deadlines at decision time. Cover just before, exactly at and after the deadline without reload, including allow and deny rules and unavailable source. [#2099](https://github.com/craigbalding/safeyolo/issues/2099) supplies the host-rule evaluator controls; cleanup is not the enforcement owner. |
| Authorization and live state | Each consumer owner covers pending and rejected edits, successful activation, reauthorization after waits, run turnover, membership and trust withdrawal, credential availability, budgets and once-grant reservation/consumption. Preserve the existing failure and no-duplicate-effect controls. |
| Regression detection | [#2110](https://github.com/craigbalding/safeyolo/issues/2110) uses the [#2098 baseline](https://github.com/craigbalding/safeyolo/issues/2098) in existing focused suites. Demonstrate a deliberate regression is detected. Separate allowed source readers and real writes; disclose static-check blind spots. Do not make current deviations permanent exemptions. |
| Integrated evidence | #2111 compares the same workloads and build mode on a named revision, including the six-call Work refresh. Report authorization reads and compilations as zero per route. Account separately for watcher and persistence work. Report Linux, macOS and nested evidence with their limits; reuse valid proof. |

Check the whole candidate diff against the current CI selectors. Record the
revision, workload, focused checks, selected jobs and remaining gaps. Use the
existing suites and proof reuse; this contract adds no workflow, benchmark,
acceptance gate or enforcement mechanism.
