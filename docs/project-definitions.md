# Portable project definitions

Use the native `safeyolo project check` command to inspect project intent before
an instance, proxy, agent or credential store exists. The check reads available
definitions. It does not acquire remote content, adopt authority or start code.
The selected deployment's review and adoption use the existing policy owner.

From the project directory on a host with the native CLI installed, run:

```sh
safeyolo project check
safeyolo project check .safeyolo/project.toml --json
safeyolo project schema
```

The first command selects `.safeyolo/project.toml` in the current directory.
An explicit manifest may be elsewhere. A directory without Git and uncommitted
files work the same way. Git origin, branch and commit do not grant authority.
The check neither hashes the whole checkout nor reads Git metadata.

Human output shows the source, definition and candidate identities, selected
values and origins, diagnostics, and checks that need a deployment. JSON
contains the full candidate, including exact control bytes and private local
selections. Keep saved candidate JSON outside committed source.

Exit status is `0` for resolved local inputs, `1` for invalid input and `2` for
unresolved input. A resolved result still leaves effective authority, credential
validity and target readiness unchecked. A missing file or local selection is
unresolved. Invalid syntax, an unsupported schema, conflicting contributions,
cycles and content mismatches are invalid. Diagnostics identify the source
reference and relevant native field when available.

## Launch from a project checkout

On the owning host, select an existing instance with its proxy running. From
the project directory, use the normal launch entry point:

```sh
safeyolo agent launch
```

Launch checks only `.safeyolo/project.toml` directly inside the selected workspace.
It does not search parent directories, read a repository's instance selector or
select another worktree. Without a manifest, ordinary harness setup continues.
Use `--no-project` to select ordinary launch explicitly. The existing
`--instance-dir PATH` or `--config FILE` selection remains authoritative.

For a project, the terminal resolves missing local values and offers numbered
selections for existing agents. The summary distinguishes fixed requirements,
source defaults and private local selections. Fixed requirements cannot change
through a local override. Optional typed overrides use `--set SETTING=VALUE`;
for the memory requirement shown below, `--set memory=1024` selects 1024 MiB.
External source directories and local service definitions must already be
available. Launch does not acquire them with ambient credentials.

Review shows the policy owner's resulting authority, including inherited
permissions, shared scope, credential custody and coverage limits. Complete
control-source changes remain available separately from effective policy changes;
source explanations are proposed data. Choose approve, decline, defer or cancel
in the terminal. Deferral and cancellation leave a prepared review pending and
apply no authority. A source change while approval is pending requires a fresh
review. The policy owner also revalidates the current authority base.

Private choices and the selected source path are retained with the canonical
project review. An unchanged adopted setup and application-only edits reuse
valid choices without another setup decision. If another directory has the same
project name, launch requires an explicit `--project-name NAME` before updating
that deployment. If controls, target and bindings are unchanged, that explicit
selection reuses the adoption without another permission prompt. Names and
copied source do not confer ownership.

After adoption, launch prepares and starts multiple agents and optional factories
through the same owner as `project prepare` and `project run`. A single ordinary
agent retains its ordinary launch owner. Bind each declared role with `--agent
ROLE=EXISTING`. Use `--room LOGICAL=LOCAL` to select a local Factory room or bind
a committed brief to its room. Launch retains these choices with the review.
Repeated launch reuses healthy roles and durable identities. Brief seeding
preserves later live operator edits. Explicit brief replacement still uses
`project brief` with the expected revision.

Fresh Factory role checkpoints require the existing `--confirm-fresh-identity`
selection. Adoption does not supply that selection. New agent identities use the
existing setup owner. Configuration and service-definition changes retain their
existing owners. A failed preparation or start retains the completed adoption
and reports the reached lifecycle stage and next action for the same deployment.
JSON contains one result with the lifecycle observation in `runtime`. Adoption,
prepared content, running state and readiness remain distinct. After an
interruption, inspect that deployment and its named diagnostics before resuming
launch with the retained operation ID; healthy roles and live work are preserved.

For automation, select the manifest, private bindings and existing agents
explicitly. With a manifest at `/operator/project/.safeyolo/project.toml`, private
bindings at `/operator/private/bindings.toml`, an instance at `/operator/instance`
and logical role `worker` bound to existing agent `alice`, review without
adopting or starting:

```sh
safeyolo --instance-dir /operator/instance agent launch --project /operator/project/.safeyolo/project.toml --bindings /operator/private/bindings.toml --agent worker=alice --review-only --json
```

JSON reports source findings separately from authority and runtime observations.
Noninteractive execution never waits for a prompt. `--decision approve`,
`--decision reject` or `--decision defer` selects an explicit decision through the
same owner. Missing inputs are returned before review or startup. Existing
`project check`, `review`, `adopt`, `show` and approval APIs remain available.

Launch prints the original `req-` operation ID before submitting review. If the
reply or terminal is lost, keep the same instance and resume with that ID. For
an original ID `req-11111111111111111111111111111111`, inspect the retained review
without deciding or starting:

```sh
safeyolo --instance-dir /operator/instance agent launch --operation-id req-11111111111111111111111111111111 --review-only --json
```

The command reads the canonical review and carries its source, choices and exact
target forward. Changed selections cannot retarget it. It does not repeat an
unknown effect. If a completed adoption differs from current policy, launch
reports that difference and requires a fresh current review before starting.

## Manifest and source roots

The manifest composes files rather than restating native schemas:

```toml
schema = "safeyolo.project/v1"

[[definitions]]
name = "access"
kind = "policy"
path = "policy.toml"
```

For `.safeyolo/project.toml`, paths belong to the directory containing
`.safeyolo`. For another manifest location, paths belong to the manifest's
directory. A nested project manifest uses the same rule for its own entries.
Native references, such as a Factory role's contract path, remain relative to
the native definition that contains them.

Every component is optional. Definition names must be nonempty and unique
across the composition, including nested projects.

| Kind | Existing definition owner |
|---|---|
| `policy`, `agents`, `grants` | Native policy TOML. `agents` and `grants` label contributions; they do not introduce new schemas. Agent launcher and resource fields also use the native agent validator. |
| `configuration` | Native `config.toml` loader. Paths are proposed settings, not active configuration. |
| `service` | Native service YAML, including capability contracts and effect definitions. |
| `factory` | Native Factory TOML and its referenced role contracts. |
| `contract`, `brief` | Exact UTF-8 role instructions or seed brief text. A seed is distinct from a live local brief reference. |
| `project` | Another project manifest. Cycles are refused. |
| `job` | Native JSON job specification and its pinned engine artifacts. |
| `artifact` | Exact helper or artifact bytes. Reading them does not authorize execution. |

Policy contributions combine disjoint native table fields. The native sequence
fields `permissions`, `check_rules`, `work_bindings` and
`scan_patterns` are additive. The canonical policy loader validates the combined
result. Equal native `version` fields may repeat. Other repeated scalar or
sequence fields conflict; file order does not select a winner. Services and
factories retain their native names, and duplicate names conflict. Composition
does not decide project versus instance-wide authority or apply any contribution.

Issued identities, approval receipts, adopted grants, credentials and private
account locators do not belong in portable definitions. Use native logical
service/host requests and local requirements. The resolver reports unsupported
deployment-bearing fields instead of treating them as issued authority.

## Shared fixed definitions

Select external sources explicitly through a private binding file. A manifest
cannot grant itself host-file or authenticated acquisition authority. A source
name selects a directory that the host caller supplied; it is not a registry or
an authenticated URL. Remote inputs must first arrive through their existing
authorized acquisition owner.

For example, the following portable entry refers to an operator-selected
`central` source root. Replace the sample digest with the reviewed file's full
lowercase SHA-256 digest before using the entry:

```toml
[[definitions]]
name = "shared-access"
kind = "policy"
source = "central"
path = "policies/access.toml"
sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
```

For a host source root at `/operator/shared-definitions`, keep this binding
outside the project source and select it explicitly:

```toml
schema = "safeyolo.project-bindings/v1"
[sources]
central = "/operator/shared-definitions"
```

```sh
safeyolo project check --bindings /operator/private/project-bindings.toml
```

Relative binding roots belong to the binding file's directory. The reserved
source name `project` always identifies the selected project root.

An unpinned fixed external input is read and retained when authorized, but the
result is unresolved. The diagnostic supplies its observed digest. Record that
digest in `definitions.sha256` or the manifest's `pins` table. Nested external
control inputs need pins too. For a shared Factory contract, for example:

```toml
[pins]
"central:contracts/owner.md" = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
```

Pin keys use `SOURCE:PATH`, with the normalized path relative to that source
root. Two projects can select the same external files without copying them.
Changed or missing content cannot silently select a replacement. Refreshing a
pin changes portable source and is reviewable through the normal owner.

Symlinks within selected roots are supported. A reference resolving outside
those roots stays unresolved until the caller selects the intended source
root in private bindings. A fixed symlink target outside the project also
needs a portable content pin. The resolver retains the selected bytes and
opens resolved path components without following a replacement symlink.

## Local requirements and typed choices

Requirements describe inputs that the selected deployment must supply. They
do not grant access or rewrite arbitrary native fields. `subject` names a
logical agent declared here or supplied by the selected deployment. A mount's `destination` names its guest path.

```toml
[requirements.checkout]
kind = "workspace"
subject = "worker"

[requirements.memory]
kind = "memory_mb"
subject = "worker"
choice = "default"
value_type = "integer"
value = 1024

[requirements.repository]
kind = "parameter"
choice = "fixed"
value = "example/repository"

[requirements.api_credential]
kind = "credential"

[requirements.reports]
kind = "service"
capabilities = ["read"]
```

`choice` is `local` by default. Local requirements have no source value. A
`fixed` or `default` choice requires `value`. `value_type` is `string` by
default; `integer` and `boolean` are also supported. Memory values must be
positive integers. A fixed choice cannot change through a local selection. A mount's optional
`read_only = true` fixes its native access mode; the private host-path choice
cannot change that mode.
A default may change locally; the resolved view records the selected value
and its origin. A local memory selection cannot replace fixed native
`agents.NAME.memory_mb` content.
During review, agent-setting contributions are compared after logical names
resolve to actual agents and services. Equal values coalesce. Disjoint agent
fields and mount destinations compose. Conflicting memory, workspace, credential or mount values stop review
before an approval is created. The error names both source fields and the actual
setting; two mount requests for one destination must agree on host path and mode.
These checks compare project contributions. The policy owner can still explicitly
adopt a reviewed change to an existing deployment setting.

`workspace`, `mount`, `credential`, `resource`, `service` and live `brief` requirements
always use local choices. Host paths, credential reference names, sensitive
provider locators and local brief identifiers belong in private bindings.
Credential bindings name existing custody references; they contain no secret
values, and the check does not resolve or validate a secret. Shareable
non-secret parameters and memory defaults may remain in source.

A `resource` binding names an existing local resource reference. Its current
availability and authority need the selected deployment. Memory requirements
infer the integer type when `value_type` is omitted.

For the preceding requirements and an operator-selected service definition,
the private binding file can contain:

```toml
schema = "safeyolo.project-bindings/v1"
[sources]
local_services = "/operator/service-definitions"
[values]
checkout = "/operator/checkouts/application"
memory = 2048
api_credential = "selected-store-reference"
[services.reports]
source = "local_services"
path = "reports.yaml"
```

The check loads that service through its canonical parser, retains its actual
definition in the candidate and checks required capability names. The selected
deployment must still assess and authorize the service, bindings and effects.
Different deployments may choose different compatible local definitions.
Bindings without a declared requirement and incompatible selections are invalid.

## Identity, live inputs and declared changes

`definition_id` identifies exact portable manifest/control bytes and fixed
dependencies. `candidate_id` also identifies selected local values and actual
local service definitions. Candidates retain those bytes for the later
review/adoption owner. This command does not adopt them.

Ordinary application source and Git metadata are outside both identities.
The contents of local named-list data are read for available policy validation
but do not enter the fixed control set. Their source declarations remain fixed.
Managed feeds, recorded evidence, live briefs and working credentials retain
their existing live owners. Their data is not frozen by a project candidate.
Unavailable local data is unresolved; checks needing a deployment stay visible.
The resolver never executes a hook, a helper, a job or a service operation.

To inspect a declared change, save JSON outside the project, edit the intended
control source, then compare with that saved result:

```sh
safeyolo project check --json > /operator/private/previous-project.json
safeyolo project check --against /operator/private/previous-project.json
```

The result names changed control inputs and local selections. It describes
declarations, not changes to effective access or a running deployment. Either
the full saved result or its `candidate` object is accepted by `--against`.

The loadable examples are in
[`examples/projects`](../examples/projects/). The minimal example resolves
without deployment state. The composition example intentionally reports local
requirements until the caller selects private bindings.

## Review and adopt for an existing agent

On the owning host, select a running instance and a deliberately chosen existing
agent. Keep machine bindings outside committed project source. For a project
whose logical agent is `worker`, an existing local agent named `alice`, an
instance at `/operator/instance` and bindings at `/operator/private/bindings.toml`,
run from the project directory:

```sh
safeyolo --instance-dir /operator/instance project review --agent worker=alice --bindings /operator/private/bindings.toml
```

Review creates an exact candidate in the existing private approval database.
The output identifies the selected agents and scope, full inherited authority,
material before/after changes, configured workspace and mount access, adopted
service dependencies, limitations and the complete redacted policy diff. A
reused agent retains permissions beyond the project declaration. Project source,
comments and annotations remain candidate data until the human policy owner
adopts the change.

The local project name defaults to the project directory name. Use `--name`
to select another deployment-local name. The name identifies the saved binding;
it grants no authority. The review returns a canonical approval ID. Keep the same instance selection
when adopting that ID. Replace `APPROVAL_ID` with the returned value:

```sh
safeyolo --instance-dir /operator/instance project adopt APPROVAL_ID
```

This explicit operator action uses the existing policy approval and
save/activation transaction. Ordinary `approvals show`, `explain`, `approve` and
`reject` remain available. Omit adoption to defer. JSON output uses `--json`.
Review and adoption do not start an agent, apply running mounts or launch a
Factory. The preparation and run commands below use the existing lifecycle owners.

The default scope is `agents`. Top-level host requests become requests for each
explicitly bound agent. A logical agent's native settings affect only its chosen
existing agent. Other top-level policy fields require `--scope instance` and the
policy owner's review; project syntax cannot select instance authority. In
instance scope, top-level host requests affect the instance while logical agent
settings still affect their explicit bindings.

Omitted fields remain in the current authored policy. Contributions from separate project files
retain the resolver's duplicate/conflict rules; project file order does not
choose a winner. Workspace, mount and memory choices enter the same policy
candidate as access changes. An existing mount at a selected guest destination
is replaced explicitly; other destinations remain. Fixed native memory settings
cannot be relaxed by a local default or binding. A supplied scalar or list setting replaces that particular field. For example,
`user_default_args` is a complete argument list, and a host's `allow` or `deny`
list is its complete selected list. Omitted fields remain. Native check rules,
work bindings and scan patterns match by their native `name`; advanced
permissions match by `action`, `resource` and `conditions`. A supplied matching
rule replaces that matcher; other rules remain. Review deliberate replacements
of existing restrictions in the complete diff before deciding.

For credential custody, a `credential` requirement can name its logical agent
in `subject` and its service binding in `service`. A local service requirement
maps that logical service name to the selected definition's actual native name. Its private selected
value names an existing custody reference. The native policy contribution must
also request or retain an explicit capability for that service. Selecting a
credential reference alone grants no service access, stores no secret and does
not verify the current provider credential. Credential resolution and gateway
checks remain with their current owners.

For a new or changed service, review first shows its current and proposed
definition, versions, shared consumers and resulting authority. The proposed
after view uses candidate annotations; they are not adopted facts. The result is
`dependency_adoption_required`, with no policy approval or activation. Adopt the
exact definition through the
[operator catalogue workflow](credentials.md#catalogue-changes-and-removals),
verify `services show`, then prepare a fresh project review.
New list and check inputs use their existing trusted adoption paths. Review
refuses unmatched dependencies before dependent policy activation; it never
hands a checkout's file paths to the privileged loader. A dependency already
adopted by another owner remains that owner's result if later policy preparation
fails. Inspect that owner and prepare a fresh project review. This workflow
provides no transaction across independent owners. Native `config.toml` changes
also require their configuration owner.

The retained candidate includes the exact resolved control bytes, fixed
references, selected local definitions and values, selected deployment and
saved/active policy base. Runtime uses adopted policy rather than rereading the
checkout as trusted configuration. A changed base, durable identity, selected listener or ingress, launcher default,
protected mount path, or relevant adopted service version makes the review stale
before activation. The review distinguishes saved and active deployment settings. Changing local
choices under the same operation ID cannot retarget the original review. Changed
choices need a fresh review. Ordinary application-code changes do not enter the
control identity.

Review prints its original operation ID before submitting. `--operation-id`
lets automation supply that ID. After a lost reply, inspect the original ID
with `approvals show` before retrying. Do not replay an applying or unresolved
operation. Canonical decisions, recovery and restore use the
[policy adoption owner](policy-adoption.md). Unselected private candidates retain
that owner's seven-day period. Current policy selects the adopted project review
by its original operation and exact revision. That reference keeps the private
control snapshot and machine bindings available while selected, without adding
another state store. Read them with `project show NAME` in the same instance.
The saved reference grants no permission by itself. A restore needs a new review
against current state; it cannot overwrite intervening work or silently renew
revoked authority.

A still-current adoption of the same resolved setup is reused without a new
permission prompt. Changed instructions or fixed executable definitions have a
different control identity even when grant names are unchanged. Retained
controls do not freeze maintained feed data, current credential resolution,
budget consumption, live briefs, expiry, revocation or later owner decisions.
Resource and live-brief references are retained local selections for their
lifecycle consumers; project adoption does not acquire a lease or replace a
live brief.

## Compare, update and retire a deployment

The private local binding retains a deployment ID across deliberate definition
updates. Coord records whether project preparation created or referenced each
brief room, atomically with room registration. Status reports that origin and
the current room identity. Repeated preparation preserves the original fact;
retiring and readopting the same name creates a new deployment binding. Missing
origin observations are reported as unavailable.

On the owning host, select the same instance and local deployment name used
for adoption. For the `project` deployment in `/operator/instance`, run:

```sh
safeyolo --instance-dir /operator/instance project status project
safeyolo --instance-dir /operator/instance project status project --json
```

Status compares the recorded source manifest with the retained portable
definition and resolved candidate. It also reports current saved/active policy,
changed contributed fields, durable agent bindings, running configuration and
pending restarts. Service versions, Factory observations and live brief
revisions come from their existing owners. Failed or unresolved source reads
are unavailable observations, not evidence that the definition is unchanged.
Use `--manifest FILE` or `--bindings FILE` to inspect another checkout or local
selection without applying it.

An application-code edit does not change the control identity. Current list
data and live briefs can change through their owners without project
readoption. Status reports those observations separately. Changes to a fixed
definition or an authorised local binding still need a deliberate review.

To update controls, edit the source and use the existing review/adopt or
interactive launch workflow. Select the local deployment explicitly when
reviewing controls from another checkout. For an existing `project` deployment
and its `worker` role bound to `alice`, select the manifest to review:

```sh
safeyolo --instance-dir /operator/instance project review /path/to/checkout/.safeyolo/project.toml --name project --agent worker=alice
```

Review reads the selected deployment's current revision and retains that base
with the proposed controls. A copied directory name cannot select another
deployment implicitly. Removed declarations are proposed policy changes;
checkout and pull never apply them. Review preserves unrelated policy and
later owner edits. A conflicting replacement names the changed field and
requires reconciliation through the policy owner. Shared contributions remain
when a deployment withdraws them. A deliberate shared change identifies its
affected adopted consumers before the decision.

To retire the selected deployment, use:

```sh
safeyolo --instance-dir /operator/instance project retire project
```

In a terminal, retirement shows the policy change, shared consumers and retained
state, then offers approval, refusal or deferral. In noninteractive mode it
prepares a review; `project adopt APPROVAL_ID` applies that exact proposal.
Retirement withdraws still-owned policy contributions and removes the selected
local project binding. Changed or shared fields remain with their current
owners. Existing agents and services are references; their running processes,
credentials and workspace data remain. Coord retains rooms, briefs and work
history. Retirement does not undo external effects or delete another owner's
state.

Retirement prints its operation ID before submitting. If the reply is lost,
inspect that original review with `approvals show`, or use
`project retire project --operation-id req-ID` in the same instance. A completed
retirement can be read through the original operation after its project binding
has been removed. An uncertain result requires inspection before another
effect.

`project rollback NAME PRIOR_APPROVAL_ID` prepares a new review of a prior
project definition. Current dependencies, policy and concurrency checks still
apply. It does not replay the old decision, overwrite an intervening edit or
renew an expired grant. Use its original operation ID after an interrupted
reply, just as for retirement.

## Prepare and run an adopted deployment

On the owning host, keep the same instance and adopted project name. The
following commands use the retained adopted controls, not the current checkout's
control files. They use the existing agent setup, start and readiness paths.
For the preceding `project` deployment, run:

```sh
safeyolo --instance-dir /operator/instance project prepare project
safeyolo --instance-dir /operator/instance project run project --json
```

Preparation reuses the selected durable identities, homes, authentication
choices and completed setup. A missing command uses the agent's saved host setup
script. If setup is missing or fails, the result names the completed stage and
the agent to inspect. Ordinary application-code edits need no new adoption.
Unadopted control edits do not change preparation or running authority.

An optional Factory definition binds each logical `roles.ROLE.agent` through
the deployment's agent selections. Its exact Markdown and harness arguments use
the existing immutable Factory snapshot, room grants and supervisor. Preparation
starts no model. Run retains the Factory checkpoint guard. Use
`--confirm-fresh-identity` only under the existing
[fresh-identity conditions](factories.md). Repeated runs reuse healthy launches;
they do not submit Work or another task. Existing Factory and agent diagnostics,
stop and start commands remain available.

The result separates adopted configuration, staged setup, current runtime and
readiness. Fixed arguments, including a declared model, cannot be replaced by a
local run option. Permitted resource defaults retain their selected value and
origin. Saved settings that differ from a live launch require an explicit stop
and start; preparation does not restart healthy agents. Missing or unverified
authentication and named resource availability cannot establish readiness. A
running client does not establish provider validity or a completed model request.
When startup fails or is interrupted, inspect the named agent or Factory before
repeating the command. Completed setup and current processes remain with their
existing owners.

### Committed and live briefs

A brief is optional. During review, `--room LOGICAL=LOCAL` selects a local room
for a Factory's logical room name or a committed brief definition name. To bind
a brief definition called `context` to `project-work`, add
`--room context=project-work` to the project review before adoption. Preparation
creates that room when needed and seeds a missing brief at expected revision 0.
Existing room access remains with Coord's membership owner. A `brief` requirement
instead selects an existing live room brief through private local bindings.

Preparation and reapplication preserve later live operator edits. To replace
the room's brief deliberately with the currently adopted `context` bytes, first
read the live revision. On the same host and instance, if that revision is 4:

```sh
safeyolo --instance-dir /operator/instance coord brief show project-work
safeyolo --instance-dir /operator/instance project brief project context --expected-revision 4
```

The existing Coord owner records operator attribution and refuses a stale
revision without changing the brief. The command prints a stable operation ID
before writing. Repeating the exact replacement returns its original result;
it does not overwrite a later live revision. A source change to the committed
brief needs project review/adoption before those new bytes can be selected.
