# Publish GitHub checks from adopted jobs

An instance owner can bind a named verifier job to a GitHub App, repository
and check name. The verifier runs in a disposable Linux job. The host publishes
its finding through separately granted Service Gateway operations. An invoking
agent supplies a pull request (PR) and its full head commit, or publishes a
native Work output. The agent cannot supply a verdict or publishing credential.

A required `publish_check` Work binding holds successful output acceptance.
It requires a positive verifier finding and confirmed publication for that
output. Producer `complete_work` still settles an execution attempt while the
requirement is pending or unavailable. Independent review remains required.
Publishing a check does not change GitHub merge rules.

## Prepare the selected host

Use the account that owns the selected instance. The examples below use
`ROOT="$HOME/.safeyolo"`. Select the same root for every command. Install a
matching host package with `assets/github-checks` and the job-authoring skill.
The selected Linux job image needs Python 3 and Git. Hosted Actions evidence
also needs the GitHub CLI (`gh`). The platform engine uses gVisor on Linux or
Virtualization.framework on a supported physical Mac. No Hyperlight runtime
is needed for these process-based verifiers.

Keep a trusted bare Git mirror with the PR base, head and recorded build/test
commits. Staging reads objects from that mirror; it never checks out candidate
files. Candidate scripts and binaries remain data. Keep local evidence under
a selected nonsecret root, with one directory per full head SHA. Lens needs
separate access to the retained binary for its independent execution.

Create a private GitHub App and install it only on the selected repository.
For the initial review-evidence and checksum jobs, select Checks read/write,
Pull requests read, Actions read and Metadata read. Add Contents read only
when authenticated source acquisition is actually needed. Select no other
write permission or bypass authority. See GitHub's [installation-token
API](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app).

Keep the App key in a private host file. Set `APP_ID` and `INSTALLATION_ID` to
the numeric identities of that App and installation. Set `REPOSITORY` to its
`OWNER/REPOSITORY` name and `APP_KEY` to the private key file. The following
commands create two host credentials with separate token permission scopes.
They do not change GitHub App permissions or repository rules:

```sh
ROOT="$HOME/.safeyolo"
printf '%s\n' '{"checks":"write","metadata":"read"}' > publisher-permissions.json
printf '%s\n' '{"checks":"read","pull_requests":"read","actions":"read","metadata":"read"}' > reader-permissions.json
"$ROOT/bin/safeyolo" --instance-dir "$ROOT" credentials add check-publisher \
  --type github_app --app-id "$APP_ID" --installation-id "$INSTALLATION_ID" \
  --repository "$REPOSITORY" --permissions-file publisher-permissions.json \
  --client-secret-file "$APP_KEY" --storage local
"$ROOT/bin/safeyolo" --instance-dir "$ROOT" credentials add check-reader \
  --type github_app --app-id "$APP_ID" --installation-id "$INSTALLATION_ID" \
  --repository "$REPOSITORY" --permissions-file reader-permissions.json \
  --client-secret-file "$APP_KEY" --storage local
```

Use the existing passphrase-storage options when that store is selected.
`credentials list --json` exposes the adopted App metadata, never its key or
installation token. The host signs an RS256 JSON Web Token (JWT), requests a
repository-scoped installation token and validates the returned scope. It
renews tokens before expiry through the existing credential refresh owner.
A locked store, missing key, invalid scope or rejected renewal leaves the
operation unavailable. There is no personal-token fallback.

## Adopt a verifier and its Work requirement

Choose an unused proposal directory, an approved room/factory, a bare mirror,
and the intended invoker name. The preparation helper copies and pins the
trusted verifier files. It writes one candidate policy, a fixed JobSpec and
the required Work binding. Existing authority stays in the saved policy.
An installed-package upgrade does not replace these retained verifier bytes.

For Review evidence, set `GIT_STORE` to the bare mirror, `EVIDENCE_ROOT` to the
host evidence root, and `INVOKER` to the existing agent name. Local PR references
use `/evidence/checks/FULL_HEAD_SHA/record.json`; the corresponding host file
is `EVIDENCE_ROOT/FULL_HEAD_SHA/record.json`. Keep its binary and log beside it
at the relative paths recorded by the existing evidence recorder.

Run the installed helper on that host:

```sh
uv run --script "$ROOT/assets/skills/job-authoring/scripts/prepare_publication.py" \
  --instance-dir "$ROOT" --name review_evidence --entrypoint review_evidence \
  --repository "$REPOSITORY" --check-name 'Review evidence' \
  --app-id "$APP_ID" --installation-id "$INSTALLATION_ID" \
  --git-store "$GIT_STORE" --evidence-root "$EVIDENCE_ROOT" \
  --evidence-prefix /evidence/checks --room engineering --factory example \
  --credential check-publisher --metadata-credential check-reader \
  --read-credential check-reader --invoker "$INVOKER" \
  --max-input-bytes 1073741824 --max-input-entries 200000 \
  --timeout-seconds 300 --max-age-seconds 3600 --output review-check-proposal
```

The output says `activation: not applied`. Review its credential references,
network routes, input roots and limits. The publisher gate receives only the
fixed-name publishing capability. A different gate reads PR/check metadata.
The verifier's optional network gate receives Actions read, with no publishing
capability. The Gateway contracts fix repository and check identity.
Preparation preserves explicit existing denials; resolve a necessary conflict
through the existing policy owner.

For Assurance map checksum, run the same helper with a new output directory,
`--name assurance_checksum --entrypoint assurance_checksum`, and
`--check-name 'Assurance map checksum'`. Omit the evidence-root, evidence-prefix
and read-credential arguments. Its verifier reads both map/checksum files from
the selected head and keeps the comparison base separate from the verifier
revision. Another check uses another trusted entrypoint and adopted definition;
the shared publisher needs no code change.

Use the normal policy check/show/apply workflow for each candidate. For the
review proposal above:

```sh
"$ROOT/bin/safeyolo" --instance-dir "$ROOT" policy check review-check-proposal/candidate.toml
"$ROOT/bin/safeyolo" --instance-dir "$ROOT" policy apply review-check-proposal/candidate.toml
"$ROOT/bin/safeyolo" --instance-dir "$ROOT" policy show
```

Read back saved and active state. A generated file or successful source test
does not establish adoption. Each proposal includes this root binding, with
the selected names and scope:

```toml
[[work_bindings]]
name = "review_evidence-publication"
room = "engineering"
factory = "example"
boundary = "publish_check"
job = "review_evidence"
repository = "owner/repository"
input = "published_work"
on_failure = "hold"
retry = "never"
require = { op = "finding", check = "review_evidence" }
```

Matching issue Work in that repository/room must select the approved factory,
including when its creator omits `factory`. Unrelated generic Work is outside
that automatic admission scope. Output obligations apply to Work retaining the
named factory. Approving a new Factory snapshot does not replace existing Work's
retained independent reviews. Current automatic policy is evaluated separately.
An existing applicable output shows an unmet requirement until it is evaluated
under the newly adopted binding. Use an authorized native review amendment only
when the retained review selection itself must change.

## Invoke and recover

An authorized agent can POST to `/checks/invoke` with only the adopted name and
typed subject. For example, replace the example head with the actual full SHA:

```json
{"check":"review_evidence","subject":{"kind":"value","value":"{\"number\":42,\"head_sha\":\"1111111111111111111111111111111111111111\"}"}}
```

For native Work, publish an immutable PR commit reference through the ordinary
output operation. Work retains and dispatches its obligation automatically.
The verifier finding and publication receipt are distinct retained results.
The receipt identifies its invocation, App, Check Run and exact subject.
Failed verification can publish `failure`; that successful write does not
qualify output acceptance. Missing or invalid evidence never yields `neutral`
or `skipped`. Documentation-only classification belongs to the adopted verifier.
The job has no caller-supplied no-binary exception.

A trusted reviewer's no-binary decision uses the JSON already emitted by
`tools/review_evidence.py verify --no-binary REASON`. Retain that unmodified
result as `HEAD/review-evidence.json` under a reviewer evidence root. Select
that root once with `prepare_publication.py --reviewer-root PATH`. Keep it
outside author mounts, with write access only for the trusted reviewer; the
job receives a read-only snapshot. Author evidence uses the separate
`--evidence-root`. The adapter checks the exact PR/head, successful decision
and nonempty reviewer reason. PR-body assertions and author-root copies do
not qualify. The publisher records and rechecks the selected snapshot's
identity like other evidence inputs.

Read `coord work show ROOM WORK_ID --json` for the current requirement and
its recovery reason. After evidence arrives, or after inspecting an interrupted
write, a current Work participant can request `resolve_action` with the current
Work version/generation, its obligation ID (or the required binding name),
`outcome: "pending"`, a summary and evidence references. The host CLI calls this
`coord work resolve-action`. This requests evaluation/reconciliation; it cannot
supply a verdict or assert successful publication. Existing event consumers can
make this bounded request when the matching evidence becomes available.

An uncertain result names `publication-...`. Read it through
`coord work prerequisite ROOM INVOCATION_ID`, or `read_work_prerequisite`.
Only a caller with current access to that native Work's room can read it.
The original verifier result is retained before the write. Reconciliation
searches GitHub for that exact `external_id` and validates its App, name,
head and conclusion. It never blindly creates a replacement Check Run.
If the effect remains unknown, acceptance stays held. A confirmed publication
survives failure of the later local Work update.

A local interception observed by the publisher's private proxy listener retains
the request, status, enforcing addon and reason in `publication_refusal`.
This applies to metadata and verifier-input reads as well as publication writes.
Work shows the retained cause and recovery separately from changes to adopted
authority. Missing evidence or access still holds acceptance.

When the listener proves that the write did not reach dispatch, the invocation
retains `not_requested`. For an approval response, inspect the named approval
and effective access before requesting pending re-evaluation of the same Work
obligation. A notification grants no access and does not retry the request.
For a timed refusal, wait for the retained `Retry-After` interval. For a denial
or setup failure, resolve the reported cause through its existing owner before
re-evaluation. The publisher validates current subject, authority and evidence
before another write. The original verifier finding and refused attempt remain
in the invocation history.

An HTTP refusal alone does not prove that the request stayed local. Without
the listener's in-process proof and confirmed teardown, an interrupted request
remains uncertain. An interception after write dispatch also requires
reconciliation; a local response cannot confirm external acceptance. Existing
uncertain invocations retain that state; an empty
GitHub listing or a later credential approval cannot convert them into a safe
retry. Inspect the original invocation and its transport evidence before any
further effect. A changed authority still refuses uncertain-send reconciliation.

Before approving output, native Work rechecks current authority, the PR head,
evidence identities and the retained external receipt. Output replacement,
continuation, changed requirements or changed authority cannot reuse an old
obligation. `verify_output` remains a passive artifact predicate;
`after_complete` remains a nonblocking follow-up.

## Select GitHub merge enforcement separately

The repository owner separately selects the required check names and the App's
numeric identity in GitHub's required-check settings. Preserve all existing
required checks and bypass restrictions. A same-name GitHub Actions check must
not substitute for the dedicated App. See [GitHub's expected-source
selection](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches#require-status-checks-before-merging).
Read back the effective rule and observe a missing/failing App result blocking
the exact PR head before claiming live enforcement. Integration must still
supply the expected head SHA at GitHub's merge boundary.

Source review, package installation, operator adoption, native acceptance and
live GitHub enforcement are separate results. The setup commands do not
establish the initial Forge/Cloud author-to-Lens journeys or the checksum
failure followed by a checksum-only pass.
