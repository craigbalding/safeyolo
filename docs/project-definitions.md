# Portable project definitions

Use the native `safeyolo project check` command to inspect project intent before
an instance, proxy, agent or credential store exists. The check reads available
definitions. It does not acquire remote content, adopt authority or start code.
Deployment review and adoption remain separate operations.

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
positive integers. A fixed choice cannot change through a local selection.
A default may change locally; the resolved view records the selected value
and its origin. A local memory selection cannot replace fixed native
`agents.NAME.memory_mb` content.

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
