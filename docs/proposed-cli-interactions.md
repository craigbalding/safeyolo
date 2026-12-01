# Proposed terminal interactions

**For Craig's review. These are proposed interactions, not captured product
results.** The explicitly labelled debug reference in section 2 is the sole
captured native presentation input. No parser, renderer, generator or test is changed by this document.
The commands remain aligned with the current CLI. Guided missing-input paths,
first-run source preference and the short authentication option are identified
beside their transcripts. Approval of this proposal
will permit a later assignment to extend the existing deterministic CLI
specification and terminal tests with these interactions. Independent review of
this document does not approve implementation on Craig's behalf.

The starting native source is
[e6f3c9f50b30a95aa3fd382481e7738718087a92](https://github.com/craigbalding/safeyolo/commit/e6f3c9f50b30a95aa3fd382481e7738718087a92). The Python comparison uses
[2d5b3a14ed141fd48c718501659ab4337543f83d](https://github.com/craigbalding/safeyolo/commit/2d5b3a14ed141fd48c718501659ab4337543f83d), supplemented by
[ae0b65bbe5aade88d438e674f4b02e9436a695db](https://github.com/craigbalding/safeyolo/commit/ae0b65bbe5aade88d438e674f4b02e9436a695db) for registrations/sharing and
[53495b17bfdf863a978249ff3fa606ebbba2a581](https://github.com/craigbalding/safeyolo/commit/53495b17bfdf863a978249ff3fa606ebbba2a581) for status/configuration. Python
supplies useful interactions, not an architecture or a Rich dependency.

The feedback source is #1716, through observation 25 and its clarifications.
This document covers the supported human CLI. It does not specify responses
from a coding model or extend the separate #1706/#1777 work. Their human
acceptance and runtime holds remain in place.

## Reading the transcripts

The examples use an ordinary Linux account `sam`, a project
`/home/sam/projects/demo`, and the default instance `~/.safeyolo`. macOS uses the
same interactions with its native runtime checks. Windows host tasks use their
native executor; the SafeYOLO issuing CLI remains on its supported host.
Commands shown at `$` run on the operator host unless a block says otherwise.
`guest$` is inside the sandbox. Native coding-client output is identified as a
handoff, not invented by SafeYOLO.

Text in square brackets describing a keypress or handoff is a review annotation,
not printed output. `[hidden input]` means the operator enters a value with echo
disabled; the value and annotation are absent from actual output. A block ending
at the next `$` has no intervening SafeYOLO output. Native clients, browsers and
shells retain their own interfaces; SafeYOLO does not fabricate their screens.

Only these narrow substitutions vary in the displayed examples:

| Substitution | Value and source |
|---|---|
| `{{RELEASE}}` | The selected published `host-` tag with its full 40-hex source commit, from verified package metadata. |
| `{{DIGEST}}` | The full lowercase 64-hex digest of the named observed certificate, package or retained result. |
| `{{URL}}` | The URL returned for the particular publication; scheme, host, port and path must be preserved. |
| `{{UNLOCK_CODE}}` | The separately generated publication unlock code, shown only to the operator. |
| `{{APPROVAL_ID}}` / `{{OPTION_ID}}` | The exact current identifiers returned by the approval owner for the reviewed request and option. Used only in explicit automation examples or requested details. |
| `{{UTC}}` | An observed timestamp rendered as `YYYY-MM-DD HH:MM:SS UTC`. |

Other example names, ports, counts, states and messages are literal scenario
inputs. They are not permission to hide variable paragraphs behind placeholders.
Counts and table rows come from the selected current result, in name order.
Paths under the operator's home use `~`; a path outside it stays absolute.
Long cells wrap below their own column; names, destinations and material warnings
are never silently clipped. Colour adds no meaning.

Hidden secret values are not command keys. Literal `q`, case and spaces are not
interpreted as menu actions. EOF/Ctrl-C cancel hidden input; existing value-format
validation still applies.

Ordinary output remains human-readable when redirected. `--json` explicitly
selects each command's existing complete structured result; this proposal adds
no common response schema. Prompts and errors go to stderr in structured mode.
Read-only JSON commands do not ask questions. A mutation with incomplete
noninteractive inputs fails before its pending effect and identifies the missing
input. Complete explicit authorization remains usable without a new prompt.

For all line prompts, Return accepts CR, LF or CRLF. Leading/trailing whitespace
and letter case do not change a displayed key. No ambiguous prefix matching is
added. Invalid input prints the listed-key reminder and repeats that prompt.
Blank input takes only the visibly stated default. Without a stated default it
repeats the choices and changes nothing. `q`, EOF and Ctrl-C cancel an uncommitted
choice; Ctrl-C exits 130. Ordinary cancellation/EOF exits 0 after its stated
retained-state message. Usage errors exit 2; failed or uncertain effects exit 1.
Job deadlines retain exit 124. Read-only reports of a legitimately stopped
component succeed. Doctor retains its documented aggregate exit rule.

Routine work is quiet. If preparation or startup has not handed over the
terminal after two seconds, one line names the wait, such as `Starting demo…`.
That line remains in scrollback. No helper chatter or success lines flash and
disappear before a terminal handoff. Failures stay visible. A returned report,
URL, changed value or terminal already supplies its own success feedback.

## 1. Install and carry the selected instance

This example starts with an ordinary Linux account, working curl/Bash/tar, and
no SafeYOLO installation. The public installer acquires verified published
host/guest artifacts. It creates no vault and starts no coding client unless
`--launch` was selected.

```text
$ curl -fLO https://github.com/craigbalding/safeyolo/releases/latest/download/install-safeyolo.sh
$ bash install-safeyolo.sh
Downloading SafeYOLO...

Linux sandbox access
  Guest-root UID 100000: traverse /home/sam and runtime parent directories.
  Runtime files in ~/.safeyolo: read and execute the selected gVisor payload.
  Directory traversal does not permit listing or reading other home files.
  ACL changes persist. Other users' effective ACL permissions are preserved.
  Host proxy: your account. Guest preparation: no host sudo.

d  Exact paths and commands
y  Apply these changes
n  Cancel
Allow host changes? [y/N]: y
Installed SafeYOLO in ~/.safeyolo.
From your project directory: safeyolo agent launch
Inspect state: safeyolo status
$
```

The ACL view appears only for changes the host plan actually needs. An already
accessible runtime gets no ACL prompt. The example grants traversal of the
named home directory, not access confined magically to its SafeYOLO child.
`d` prints every selected path, permission and literal command from the existing
host-preparation plan, then returns to the same decision. For this fixture:

```text
Allow host changes? [y/N]: d
UID 100000
  Traverse: /home/sam
  Traverse: /home/sam/.safeyolo
  Traverse: /home/sam/.safeyolo/libexec
  Read/execute: /home/sam/.safeyolo/libexec/runsc
Command: setfacl --no-mask -m user:100000:--x,m::rwx /home/sam
Command: setfacl --no-mask -m user:100000:--x,m::rwx /home/sam/.safeyolo
Command: setfacl --no-mask -m user:100000:--x,m::rwx /home/sam/.safeyolo/libexec
Command: setfacl --no-mask -m user:100000:r-x,m::rwx /home/sam/.safeyolo/libexec/runsc
Allow host changes? [y/N]: perhaps
Enter y, n or d.
Allow host changes? [y/N]:
Installation cancelled before host changes.
$
```

The real plan can include additional selected runtime files or a different
existing mask. It must enumerate them; the example is not a replacement ACL
algorithm. Missing packages, subordinate-ID delegation or AppArmor authorization
are separate actual changes. Before the same consent, display their exact
package/setting and whether the displayed command uses sudo. Do not retain the
old claim that guest extraction needs sudo.

After EOF or Ctrl-C at consent, the same cancellation message appears. Already
verified downloads remain reusable. No configuration is described as installed
until activation and command selection are verified. A failed stage reports its
actual reached state:

```text
Could not prepare the Linux guest: user namespaces are unavailable.
Verified downloads retained. The instance was not activated.
Inspect the host prerequisite: safeyolo doctor
$
```

For a packaged install, the operator is in the unpacked verified bundle. Its
current `install.sh` route uses the same host plan and completion text:

```text
$ bash install.sh --instance-dir "$HOME/SafeYOLO work" --command-dir "$HOME/bin"
Installed SafeYOLO in ~/SafeYOLO work.
From your project directory: "$HOME/bin/safeyolo" --instance-dir "$HOME/SafeYOLO work" agent launch
Inspect state: "$HOME/bin/safeyolo" --instance-dir "$HOME/SafeYOLO work" status
$
```

The displayed command uses shell-expandable quoting. For an ordinary
installation where PATH and normal selection already point at the new instance,
the two unqualified commands from the first transcript are the exact handoff.
An environment-selected intended instance also needs no repeated selector.
If PATH points elsewhere, qualify the executable. If the selected environment
points elsewhere, qualify the instance. Qualify both only when both conflict.
No second installation summary is printed for `--launch`; it flows directly into
section 3. Cancellation there leaves the installation ready.

Conflicting existing state is preserved:

```text
$ bash install-safeyolo.sh --instance-dir "$HOME/.safeyolo"
~/.safeyolo already contains an instance. It was not replaced.
Inspect it: safeyolo status
For another instance, choose --instance-dir PATH.
$ safeyolo --instance-dir "$HOME/missing" status
No instance configuration at ~/missing/config.toml.
Use the installed instance, or install into ~/missing first.
$
```

Explicit `--instance-dir`/`--config` selection wins over environment selection;
then the executable's containing instance and default `~/.safeyolo` apply, as
the shipped help specifies. Every emitted recovery command uses that selected
context. Help never performs lookup, initialization, repair or service startup.

## 2. Discover actions without reading a manual

No installation, credentials or running proxy are needed for these views.

```text
$ safeyolo
SafeYOLO - run coding agents with controlled access

Start here
  agent list             List agents
  agent add NAME FOLDER  Set up an agent for a project
  agent start NAME       Start a saved agent
  status                 Show this instance's state
  watch                  Review access requests

Manage
  agent                  Start, stop, attach and configure agents
  credentials            Manage host credentials and the vault
  services               Inspect and authorize service access
  policy                 Inspect and change policy
  doctor                 Check host and proxy health
  logs                   Read recent events
  upgrade                Review a component upgrade

All command groups: safeyolo --help
Options and examples: safeyolo COMMAND --help
$ safeyolo credentials
Credentials - manage host credentials

  list                   List saved credentials
  add [NAME]             Add an API key or token
  import-client          Import an existing Claude or Codex subscription login
  init                   Set up vault storage
  unlock / lock          Control proxy access to a passphrase vault
  remove NAME            Remove a saved credential

More commands and options: safeyolo credentials --help
$ safeyolo credentials add --help
Add an API key or bearer token to the host vault.
Usage: safeyolo credentials add [NAME] [--type bearer|api_key|oauth2]

Without a value source, enter the value without echo.
  --value-file FILE      Read a private file
  --value-env NAME       Read a host environment variable
  --stdin               Read standard input
  --storage MODE        Select local or passphrase storage on the first write
  --passphrase-file FILE  Unlock passphrase storage for this operation

For a Claude or Codex subscription: safeyolo credentials import-client --help
OAuth renewal options: safeyolo credentials add --type oauth2 --help
$ safeyolo vault
Use credentials to manage the host vault: safeyolo credentials
$ safeyolo credentials ad
Unknown credentials command: ad.
Use safeyolo credentials for common actions.
$ safeyolo agent start
Missing agent name.
Usage: safeyolo agent start NAME
List agents: safeyolo agent list
$
```

The optional interactive name in `credentials add` is a small adaptation for
explicit feedback about its missing argument. It does not rename the command.
`vault` gives a useful correction rather than adding another hierarchy.
The accepted agent overview pattern is retained:

```text
$ safeyolo agent
Agents

  list                    List agents
  add NAME FOLDER         Set up and start an agent
  start NAME              Start a saved agent
  stop NAME               Stop its sandbox and coding terminal
  status NAME             Show its state
  config [NAME]           Inspect or change saved settings
  diag NAME               Diagnose runtime and guest control
  attach NAME             Return to its coding terminal
  shell NAME              Open a guest shell
  watch NAME              Follow its activity
  auth NAME               Review authentication
  rename NAME NEW_NAME    Rename a stopped agent
  remove NAME             Remove an agent and its private home

Advanced
  launch [FOLDER]          Guide harness and login setup
  create NAME             Save a definition without starting
  configure NAME          Set native launch options
  lifecycle NAME          Manage scheduled starts
  cleanup NAME            Clean stopped runtime records
  recover NAME            Recover guest control
  present NAME            Open its desktop
  publish NAME            Share an HTTP port
  publications NAME       List its HTTP publications
  unpublish NAME          Stop a publication
  mount NAME HOST:GUEST   Add a live mount
  unmount NAME GUEST      Remove a live mount
  mounts                  Edit saved mounts

Options and examples: safeyolo agent COMMAND --help
$
```

Existing compiled presentation reference, captured 1 December at 09:00:39 UTC:
`/home/agent/1704-owner/rust-target/debug/safeyolo`, version
`safeyolo 0.1.0 commit=unknown profile=debug`. Bare `agent` returned 0.
This supplied bounded capture is an actual existing debug output, **not installed
production or release qualification**. The unchanged Spec/generator owners were
compared with the selected source. Its complete captured overview is:

```text
Agents

  rename NAME NEW_NAME       Rename a stopped ordinary agent, preserving its identity, home and policy grants. Stop the agent first. Saved Lab names are retained; approved Factory name bindings must be changed by their owner.
  list                       List saved agents and their observed state.
  add NAME FOLDER            Set up and start an agent for a project folder. Use --no-run to save it for later.
  start NAME                 Start a saved agent by name from any folder.
  stop NAME                  Stop the agent sandbox and coding terminal.
  status NAME                Show the selected agent’s saved and observed state.
  config [NAME]              Show or edit settings for the next sandbox start. Omit NAME for host launcher defaults.
  diag NAME                  Check the agent from saved settings through proxy and guest control.
  remove NAME                Stop and remove this agent, including its private home by default.
  attach NAME                Return to a running coding terminal.
  shell NAME                 Open a shell in the running sandbox.
  watch NAME                 Follow activity for the selected agent.
  auth NAME                  Inspect or change how the agent authenticates.

Advanced
  launch [FOLDER]            Guide first-use harness and authentication setup.
  create NAME                Save a definition without starting it.
  configure NAME             Set native launch options for a named agent.
  lifecycle NAME             Manage scheduled starts for a saved agent.
  cleanup NAME               Clean up stopped runtime records.
  recover NAME               Recover guest control.
  present NAME               Open a desktop session for the agent.
  publish NAME               Publish an agent HTTP port.
  unpublish NAME             Stop a selected publication.
  publications NAME          List active publications for a named agent.
  mount NAME HOST:GUEST[:ro] Add a mount to this running sandbox.
  unmount NAME GUEST         Remove a mount from this running sandbox.
  mounts add|update|remove NAME PATH Edit mounts for the next run.

Use agent COMMAND --help for options and examples.
```

The proposed overview above retains the aligned inventory, ordinary/advanced
separation and one help pointer. It shortens the rename/configuration paragraphs
and moves implementation exceptions into scoped help. The source reference is
not blanket acceptance of its wording, order or behavior. All other terminal
sequences in this document remain proposed.

### Full help and scoped discovery

The full top-level view is still navigation. It does not concatenate the
subsystem manuals. Its complete proposed output is:

```text
$ safeyolo --help
SafeYOLO - run coding agents with controlled access
Usage: safeyolo [--instance-dir PATH | --config FILE] [--json] COMMAND

Start here
  agent list             List agents
  agent add NAME FOLDER  Set up and start an agent for a project
  agent start NAME       Start a saved agent
  status                 Show this instance's state
  watch                  Review access requests

Manage and recover
  agent                  Start, stop, attach and configure agents
  start / stop           Control the host proxy and managed Coord
  doctor                 Check host and proxy health
  logs                   Read retained audit events
  resources              Inspect measured resource use
  inspect                Explore an agent's access and evidence
  diagnose               Check policy and audit availability
  observations           Read current runtime counters
  upgrade                Review a component upgrade

Configure access
  configure              Set up connections, support and delegated approvals
  credentials            Manage host credentials and the vault
  services               Inspect and authorize scoped service access
  policy                 Inspect, validate and activate policy
  tls                    Inspect certificates and TLS settings
  mount                  Protect host paths from writable extra mounts
  approvals              Inspect requests and delegated decision access

Advanced
  init                   Create a fresh instance configuration and identity
  config                 Validate an instance configuration
  traffic                Inspect retained connection evidence
  support                Inspect scoped support access and operations
  coord                  Rooms, messages, native work and signals
  signals                Manage host evidence sources and adopted responses
  factory                Set up and run supervised agent roles
  guest                  Acquire and select guest images and kernel assets
  job                    Validate, run and schedule bounded jobs
  lab / demo             Run owned lab and demonstration instances
  instance               Run and clean temporary instances
  cli                    Print the CLI specification, reference or Rust definitions
  helpers                Packaging, client and transport tools

Options
  --instance-dir PATH    Select an instance directory
  --config FILE          Select its TOML configuration instead
  --json                 Select the command's complete structured result
  --version              Show executable version and source identity
  --help, -h             Show help for the selected command
  --dangerously-allow-root  Override the ordinary-account refusal for this invocation

Explicit instance selection overrides SAFEYOLO_NATIVE_CONFIG_PATH,
SAFEYOLO_CONFIG_DIR, SAFEYOLO_HOME, the installed executable's instance,
then ~/.safeyolo. Conflicting explicit selectors are refused.
Use an ordinary host account. Instance creation and proxy startup refuse root
unless explicitly overridden by --dangerously-allow-root or
SAFEYOLO_DANGEROUSLY_ALLOW_ROOT=1.
Human output remains the default when redirected. Help starts no services.

Examples
  safeyolo agent add demo . --harness codex
  safeyolo agent start demo
  safeyolo status --json

Use safeyolo COMMAND for its overview; COMMAND --help for options and examples.
$
```

Bare service, policy and TLS discovery use the same aligned inventory pattern
as bare `agent`, with these literal screens:

```text
$ safeyolo services
Services - inspect and authorize scoped access

  list                     List accepted service definitions
  show NAME                Show a service and its capabilities
  authorize AGENT SERVICE  Grant a selected capability
  authorized AGENT         Inspect an agent's service access
  revoke AGENT SERVICE     Remove that agent's service access

Advanced
  bind                     Approve contract values for a capability
  approvals                List pending credential permissions
  approve                  Grant a risky route's offered lifetime
  grants                   List risky-route grants
  revoke-grant ID          Revoke a risky-route grant
  generate FILE            Generate a definition or host projections offline
  check FILE               Validate a definition or host package offline
  assess-host              Assess selected host authority offline

More commands and options: safeyolo services --help
$ safeyolo policy
Policy - inspect, validate and activate access rules

  show                     Inspect saved versus effective policy
  check FILE               Validate a policy without activating it
  evaluate FILE REQUEST    Evaluate a request description offline
  apply FILE               Validate and activate a policy
  capabilities             Show supported policy controls

Advanced
  assess REQUEST_ID FILE   Assess a candidate against a retained snapshot
  restore APPROVAL_ID      Prepare a snapshot restore for review
  feeds                    Inspect and manage destination feeds

More commands and options: safeyolo policy --help
$ safeyolo tls
TLS - certificates, upstream trust and passthrough

  ca                       Inspect this instance's public CA
  upstream                 Show or select an additional upstream CA bundle
  passthrough              List, add or remove passthrough destinations

More commands and options: safeyolo tls --help
$
```

Explicit group help supplies all supported signatures for that group, followed
by its relevant effects and an example. The full proposed views for these
groups are:

```text
$ safeyolo services --help
Services - inspect and authorize scoped access
Usage: safeyolo services COMMAND

  list
  show NAME
  authorize AGENT SERVICE --capability NAME [--credential NAME] [--account NAME]
            [--host HOST] [--allow-host-network]
  authorized AGENT
  revoke AGENT SERVICE
  bind AGENT SERVICE CAPABILITY --bindings FILE
  approvals
  approve AGENT SERVICE METHOD PATH [--lifetime once|session|remembered]
  grants
  revoke-grant ID
  generate OPENAPI_OR_HOST_PACKAGE_FILE
  check DEFINITION_OR_HOST_PACKAGE_FILE
  check HOST_PACKAGE_FILE GENERATED_PROJECTIONS_FILE
  assess-host TARGET_CONFIG_JSON ISSUER_ID GRANT_ID
              [--proposed-grant FILE] [--known-effects FILE]

list/show read the running gateway's accepted catalogue.
authorize selects a capability, account and credential; credential-free services
omit --credential. --host maps the selected destination.
--allow-host-network explicitly permits host-wide network access.
Service authorization, credential permission, contract binding and risky-route
grants are separate. revoke keeps the stored credential for other uses.
generate/check/assess-host are offline; they activate nothing and grant no access.
generate emits its requested document on stdout.
--json selects complete structured results where supported; it never prompts.

Example: safeyolo services authorize demo notes --capability read-notes --credential notes-key
Use safeyolo services COMMAND --help for that command's options and effects.
$ safeyolo policy --help
Policy - inspect, validate and activate access rules
Usage: safeyolo policy COMMAND

  show [--json]
  check FILE
  evaluate FILE REQUEST_JSON [--json]
  apply FILE [--json]
  capabilities [--json]
  assess SNAPSHOT_REQUEST_ID FILE [--json]
  restore APPROVAL_ID --operation-id req-ID [--json]
  feeds example|configure|status|refresh|rollback

show distinguishes saved and effective policy; unavailable active state stays
unknown. check/evaluate are offline and spend no quota. apply activates validated
policy. assess uses a retained snapshot; restore prepares a separate decision.
Feeds keep their accepted snapshot until a successful refresh or selected rollback.

Example: safeyolo policy check ./policy.toml
Feed syntax: safeyolo policy feeds --help
Use safeyolo policy COMMAND --help for that command's options and effects.
$ safeyolo tls --help
TLS - certificates, upstream trust and passthrough
Usage: safeyolo tls COMMAND

  ca [--pem] [--json]
  upstream [FILE | --clear] [--json]
  passthrough list [--json]
  passthrough add HOST[:PORT] [--json]
  passthrough remove HOST[:PORT] [--json]

ca reads the selected CA; --pem exports its public certificate only.
upstream adds trust to packaged public roots; --clear removes only that addition.
Passthrough keeps TLS end to end. HTTP credential and route checks are unavailable
on that traffic; network controls remain.
Settings changes apply at the next proxy start. Existing connections are unchanged.

Example: safeyolo tls upstream ./company-ca.pem
Use safeyolo tls COMMAND --help for that command's options and effects.
$
```

For the previously reported credentials-family manual dump, the deliberate full
reference is separate from the short bare overview:

```text
$ safeyolo credentials --help
Credentials - manage host credentials
Usage: safeyolo credentials COMMAND

  list [--passphrase-file FILE]
  add [NAME] [--type bearer|api_key|oauth2]
      [--value-file FILE | --value-env NAME | --stdin]
  import-client [NAME] [--client codex|claude] [--auth-file FILE] [--expires-at TIME]
  init [--storage local|passphrase] [--passphrase-file FILE]
  unlock [--passphrase-file FILE]
  lock
  remove NAME [--passphrase-file FILE]

Advanced
  import-codex NAME --agent AGENT --auth-file FILE [--scope persistent|run]
               [--expires-at TIME]
  reference NAME --provider onepassword --reference op://VAULT/ITEM/FIELD
            [--type bearer|api_key]
  provider --executable /absolute/host/path/to/op
  approve FINGERPRINT --destination HOST
  refresh-host-task BINDING

Store writes accept --storage local|passphrase and --passphrase-file FILE.
Storage is created at the first valid write. An existing store keeps its type.
Passphrase storage needs explicit unlock after proxy restart; CLI operations need
its passphrase again. 1Password references store metadata locally and resolve
values on the host. A subscription import is distinct from adding a bearer/API key.
Incomplete scripted input is refused; terminal guides show only available sources.

Examples
  safeyolo credentials add notes-key
  safeyolo credentials import-client

OAuth renewal options: safeyolo credentials add --type oauth2 --help
Use safeyolo credentials COMMAND --help for that command's options and effects.
$
```

Leaf help contains the selected leaf's complete options, effect and example,
without appending unrelated group prose. The credential-add leaf shown earlier
and these examples fix the ordinary and advanced scoped-help pattern:

```text
$ safeyolo tls ca --help
Inspect this instance's public certificate authority (CA).
Usage: safeyolo tls ca [--pem] [--json]

  --pem   Export the public certificate in PEM format
  --json  Show certificate metadata as JSON

The private key is never exported. No setting changes and no service starts.
Example: safeyolo tls ca --pem > ./safeyolo-ca.pem
$ safeyolo services authorize --help
Grant an agent one service capability through the running gateway.
Usage: safeyolo services authorize AGENT SERVICE --capability NAME
           [--credential NAME] [--account NAME] [--host HOST] [--allow-host-network]
           [--json]

  --capability NAME    Select a capability from services show SERVICE
  --credential NAME    Select a stored credential; omit for credential-free services
  --account NAME       Select the account used by this capability
  --host HOST          Map the service destination
  --allow-host-network  Explicitly permit host-wide network access
  --json               Return the complete result

Credential policy and risky-route controls still apply.
Example: safeyolo services authorize demo notes --capability read-notes --credential notes-key
$ safeyolo credentials add --type oauth2 --help
Store an OAuth 2.0 access token and its host-held renewal inputs.
Usage: safeyolo credentials add NAME --type oauth2 --value-file FILE
           --refresh-token-file FILE --token-url URL [--client-id ID]
           [--client-secret-file FILE] [--expires-at TIME]
           [--storage local|passphrase] [--passphrase-file FILE]

  --value-file FILE          Read the access token from a private file
  --refresh-token-file FILE  Read the refresh token from a private file
  --token-url URL            Use this provider token endpoint for renewal
  --client-id ID             Select the provider's client identifier
  --client-secret-file FILE  Read a required client secret from a private file
  --expires-at TIME          Record the current token's expiry
  --storage MODE            Select storage on the first write
  --passphrase-file FILE    Unlock passphrase storage for this operation

Obtain these values through the provider's supported authorization workflow.
This command does not acquire a coding-agent subscription login.
Example: safeyolo credentials add notes-login --type oauth2 --value-file ./access-token --refresh-token-file ./refresh-token --token-url https://notes.example.test/oauth/token
$
```

The full signatures retain their current parser owners. No action is removed
from full help. Hidden launcher/entrypoint plumbing stays in `helpers --help`;
`cli spec|reference|rust` retain explicit authoring output. Normal incomplete
arguments name the missing operand. Unknown options identify their spelling and
the exact leaf help, without printing the family manual:

```text
$ safeyolo services authorize demo
Missing service name.
Usage: safeyolo services authorize AGENT SERVICE --capability NAME
$ safeyolo tls ca --certificate
Unknown option for tls ca: --certificate.
Options: safeyolo tls ca --help
$
```

Help is read-only and identical before installation, with stopped services and
with redirected input. `--json` does not turn a help screen into a data operation.
A complete explicit mutation keeps its existing authority checks; an incomplete
scripted one returns usage error 2 without prompting or starting services.

### Short forms across ordinary journeys

Use the context already selected and the existing short forms below. These
are literal human forms, not prefix matching or a renamed command tree.

| Ordinary action | Command or input to use |
|---|---|
| Launch from the project directory; reuse saved harness/authentication | `safeyolo agent launch` |
| Start a fully configured saved agent from another directory | `safeyolo agent start demo` |
| Inspect saved agent settings | `safeyolo agent config demo` — no redundant `--show` |
| Inspect agent diagnostics | `safeyolo agent diag demo` |
| Start in the background; run one guest command | `safeyolo agent start review -d`; `safeyolo agent shell review -c 'pwd'` |
| Read three agent events; filter credential events | `safeyolo logs -a demo -n 3`; `safeyolo logs -a review -e credential` |
| Add a key or import a subscription | `safeyolo credentials add`; `safeyolo credentials import-client` — select the displayed kind/source rather than transcribing flags |
| Review and decide a request | `safeyolo watch`, then its displayed `a`, `p`, `d` or `l`; no copied approval ID |
| Publish for the default 900 seconds | `safeyolo agent publish demo --port 3000 --audience local` — omit `--ttl 900` |

These reuse the pinned Python CLI's direct positional actions and current
`operator-cli.json` aliases/defaults. In help, show `--detach, -d`,
`--command, -c`, `--agent, -a`, `--tail, -n` and `--event, -e` at their leaves;
ordinary examples use the short form. The other ordinary families in sections
8–11 already use positional names, displayed selections and defaults: for
example `safeyolo configure connection` then Return for `verify` and `local`,
`safeyolo policy show`, `safeyolo tls ca`, `safeyolo job validate ./check.json`,
`safeyolo coord room list` and `safeyolo signals`. Do not add selectors, JSON,
full paths, default lifetimes or repeated saved choices to those human paths.
Keep an explicit audience, capability, nondefault lifetime or conflicting
instance selector where it changes the effect. The complete scripted forms
remain in scoped help. The only new option spelling is `--auth` in section 3;
no guessed abbreviations or new completion framework are proposed.

## 3. Launch, choose a harness and reach the client

The operator is in `~/projects/demo`. No saved agent or explicit harness exists.
Guided launch supports shipped Claude and Codex setups. Pi's separate host
script is not falsely advertised as a qualified guided-launch option.

```text
$ safeyolo agent launch
Choose a coding agent
  1  Claude Code
  2  Codex
  q  Cancel
Harness [1/2/q]:
Choose 1, 2 or q.
Harness [1/2/q]: 1
Preferred host credential source
  1  SafeYOLO local vault - not configured
  2  1Password - unavailable (op CLI not installed)
  q  Cancel
Source [1]:
Claude authentication
  1  Host credentials - keep provider credentials outside the sandbox
  2  Sandbox login - the agent can read the credentials
  q  Cancel
Authentication [1]:
Claude credentials - host
No compatible vault entry or supported host login found.
  f  Select an existing subscription login file
  b  Back
  q  Cancel
SafeYOLO cannot acquire a fresh host subscription login here.
Choice [f/b/q]: b
Claude authentication
  1  Host credentials - keep provider credentials outside the sandbox
  2  Sandbox login - the agent can read the credentials
  q  Cancel
Authentication [1]: 2
Agent: demo (Claude Code)
  Host: SafeYOLO prepares agent files and settings as your account.
  Sandbox: Claude Code runs in YOLO mode.
  Shared read/write: ~/projects/demo -> /workspace
Create agent and share workspace? [y/N]: y
[handoff to the native Claude Code terminal]
```

The first-run source choice precedes authentication and is saved for this
instance as a nonsecret preference. It does not create, unlock or populate a
vault, fetch a secret, or authorize a service. Installation itself still asks
no storage question. The same choice appears if the first onboarding action is
`agent auth`, before selecting credentials. Subsequent onboarding reuses the
preference; actual source readiness is checked again when needed. Section 4
specifies the other readiness states and repair path. Saving this preference
through the existing host configuration owner is the small onboarding addition
required by observation 06, not an already implemented capability.
An explicit `--auth client` already selects guest custody and skips unused
host-source setup for that operation. The next host-held onboarding operation
still establishes the preference if none exists.

The custody default is host-held, correcting the earlier illustrative
sandbox-default prompt. No vault is initialized while exploring an unavailable
host subscription route. The shipped Claude/Codex subscription gateways are
not presented as a generic API-key sign-in route. Existing supported import appears when a readable
compatible file exists; section 4 supplies that branch. Keychain-only or malformed
files are labelled unavailable/unsupported, not offered as verified logins.
Known readiness is determined before requesting a credential name or starting
work. The lack of fresh host-only subscription acquisition is an explicit product
limit, not simulated sign-in, a demand to install Claude on the host, or a silent
change of custody.

The native client owns sign-in, account selection and its own terminal. The
operator completes its supported login there and sends a real task there;
SafeYOLO prints no fabricated authentication/inference success. Its ordinary
configured provider access uses existing setup authorization. Unrelated or
unclassified connector credentials remain a separate decision in section 6.

On a new Codex selection, replace only `Claude Code`/`Claude` by `Codex` in these
screens. Its supported source inspection distinguishes an existing agent-local
login from a found host login. During an explicit authentication review, this
scenario has an existing guest login and valid saved authorization:

```text
Codex login
  1  Keep this agent's saved login (account identity unavailable)
  2  Continue with normal approvals using the saved login
  q  Cancel
Host import unavailable: this agent already has login state.
Choice [1]:
[continue with the retained login; no reset, copy or new authorization]
```

`1` reuses the saved authorization. `2` performs no import or new adoption;
existing policy and ordinary approvals govern its requests. Neither choice
resets authentication. If the login lacks authorization, its first option is
instead `1  Review authorization for this agent's saved login`; selecting it
opens the concrete adoption review in section 4 before granting anything.
Ordinary relaunch reuses a valid saved choice without this menu. The copy owner
refuses to overwrite an existing `auth.json`, including unsupported retained state.

In the separate host-only scenario, the stopped agent has no login, and a
supported readable host login exists:

```text
Codex login
  1  Copy the supported host login for sam@example.test into this agent
  2  Start without importing a login
  q  Cancel
The copied login will be readable by the agent. The host file stays unchanged.
Choice [1]: 1
[copy, then the existing login-adoption review if authorization is missing]
```

Copying does not itself grant provider access. A copy failure prints
`Codex login was not copied. Saved agent kept; inspect: safeyolo agent auth demo`.
If agent login state appears before copying, print `Host import refused: this
agent now has login state. Review: safeyolo agent auth demo` and preserve both
files. `2` means no import; it must never be labelled a forced fresh sign-in.
A file's safe account metadata is not proof the provider will accept it.
When neither source exists, start Codex's own supported guest sign-in only
after the explicit sandbox-custody choice, as below.

For observation 23, a separate `codex-demo` fixture has neither an agent login
nor a supported host login. Client-held custody was explicitly selected. Its
first launch leads with the only ordinary next action:

```text
$ safeyolo agent launch ~/projects/codex-demo --harness codex --auth client
[first setup/workspace consent, naming codex-demo and Codex]
No Codex login found.
Press Enter to sign in inside the sandbox, or q to cancel:
[handoff to native Codex for its own sign-in]
```

No routing-discovery paragraph, speculative failure advice, instance-qualified
command list or unexplained “displayed action” precedes that prompt. Enter
starts the native client; it does not claim that authentication completed. `q`
or EOF leaves the saved setup stopped and prints `Launch cancelled. Resume:
safeyolo agent launch --name codex-demo`. A failed provider/login exchange then
gets its actual failure-specific recovery, as in section 6.

The supported selected-file path remains in deliberate authentication guidance,
rather than the empty first-launch prompt:

```text
$ safeyolo agent auth codex-demo
codex-demo - Codex, stopped; sandbox-held login missing
  1  Keep sandbox-held authentication; sign in on the next launch
  i  Copy an existing login file
  q  Cancel
Choice [1]: i
Host login file: /home/sam/private/codex-login.json
Supported Codex login found for sam@example.test.
The guest can read the copy. The host file stays unchanged.
Copy to codex-demo? [y/N]: y
Login copied to codex-demo.
Launch: safeyolo agent launch --name codex-demo
$
```

The existing source/copy/adoption owners still validate the selected file and
provider authorization separately. Copy alone grants no proxy authority. An
existing agent login is not overwritten; an invalid/unreadable file reports its
actual source error and leaves authentication unchanged. The complete explicit
`credentials import-codex` adoption route in section 4 remains available to
scripts and trusted provisioning. No fresh host-login acquisition is invented.

Saved harness, workspace and still-valid authentication choices are reused on
the next `agent launch` or `agent start demo`. They are not asked again. Declining
setup prints `Launch cancelled. No agent was created.` If earlier preparation
was saved, interruption instead reports the actual boundary:

```text
^C
Authentication incomplete. Agent demo and its home are retained; it is stopped.
Resume: safeyolo agent launch --name demo
$ safeyolo agent launch --name demo
Claude credentials - host
No compatible vault entry or supported host login found.
  f  Select an existing subscription login file
  b  Back
  q  Cancel
SafeYOLO cannot acquire a fresh host subscription login here.
Choice [f/b/q]: q
Authentication unchanged. Agent demo remains stopped.
Resume: safeyolo agent launch --name demo
$
```

Cancel/EOF at a stage with no saved agent says so instead. Already completed
setup is retained and verified before resumption; no duplicate agent, empty
placeholder credential or silent sandbox fallback is created. For redirected
input with no saved/explicit harness:

```text
$ safeyolo agent launch </dev/null
Choose a harness in a terminal, or select --harness claude or --harness codex.
No agent was created.
$
```

Scripts preserve complete explicit setup/authorization interfaces. Merely
selecting a harness or custody does not waive first workspace-sharing consent.
Complete existing authorized configuration can start noninteractively.

**Small spelling adaptation:** accept and lead human help/recovery with `--auth`
for the existing `--authentication` option, for launch and auth. Preserve the
long spelling for maintained scripts as explicitly requested. There are no
other command renames or implicit prefix aliases in this proposal.

```text
$ safeyolo agent launch --harness claude --auth client
[reuse eligible saved choices, or obtain the first setup consent above]
[handoff to native Claude Code]
```

New private agent homes are created as 0700, including under umask 0002. An
existing unsafe path is retained and refused, rather than silently relaxed or
described as a successful setup. In this example the home is verified as owned
by `sam` with mode 0777:

```text
Could not prepare demo: ~/.safeyolo/agents/demo/home has unsafe mode 0777.
Saved state retained. No coding agent started.
Make your private home owner-only: chmod 0700 ~/.safeyolo/agents/demo/home
Resume: safeyolo agent launch --name demo
$
```

An ownership mismatch reports the observed owner instead; it does not prescribe
that permission command or replace the directory. Setup, download and attachment
failures retain the same agent/context and name the failed stage once. No failed
startup is replaced by a disappearing success screen.

## 4. Host credentials, storage and supported authentication

### Vault comparison and first useful action

The preferred source is established during first-run onboarding in section 3,
before a generic key/token write. A populated store is never inferred from that
preference. In the first-run source screen, the local row reports exactly
`not configured`, `empty`, `locked (passphrase)`, `unavailable` or `configured`
from the selected store's observation; an unreadable store is not called empty.
The 1Password row uses exactly one of these current observations:

| Readiness | Source row |
|---|---|
| No host executable found | `2  1Password - unavailable (op CLI not installed)` |
| Executable found; proxy authentication unavailable | `2  1Password - installed; proxy authentication unavailable` |
| Executable and proxy authentication usable | `2  1Password - usable by the proxy (API keys and bearer tokens)` |
| Probe failed or proxy environment could not be inspected | `2  1Password - readiness unknown` |

The initial default is `1`; an existing preference is the displayed default.
Selecting an unavailable/unknown 1Password source saves that preference, without
claiming readiness, and enters the exact setup/quit
interaction under [1Password source readiness](#1password-source-readiness),
with `1Password readiness could not be checked. No credential was read.` and
`q  Quit and check host authentication` for the unknown case. It never
substitutes local storage. `q`/EOF/Ctrl-C before selection prints `Onboarding cancelled. Credential
source unchanged; no vault created.` A saved preference survives a later
authentication cancellation. Rerunning `safeyolo agent launch` in the same
project resumes that authentication step without asking for the source again.

For usable 1Password, the first-run selection and connected subscription branch
are literal:

```text
Preferred host credential source
  1  SafeYOLO local vault - not configured
  2  1Password - usable by the proxy (API keys and bearer tokens)
  q  Cancel
Source [1]: 2
Claude authentication
  1  Host credentials - keep provider credentials outside the sandbox
  2  Sandbox login - the agent can read the credentials
  q  Cancel
Authentication [1]:
Claude credentials - host
Preferred source: 1Password for API keys and bearer tokens.
Claude subscription import and renewal require the local vault.
No compatible vault entry or supported host login found.
  f  Select an existing subscription login file for local-vault import
  b  Back
  q  Cancel
SafeYOLO cannot acquire a fresh host subscription login here.
Choice [f/b/q]: q
Authentication unchanged. Preferred source kept; no vault created.
$
```

A supported host login or compatible saved subscription uses the import/entry
selection below, with the same local-vault requirement visible before import.
That explicit import consent does not change the preferred key/token source.
A key/token operation needing an unusable preferred source prints
`Preferred source: 1Password; authentication unavailable. No credential was read
or source changed.` followed
by its setup/quit interaction. After the operator repairs host `op`, the same
launch rechecks it and resumes with the saved choice. Changing source explicitly
at a later key/token operation uses `s` below; it does not change login custody.
An unavailable 1Password source does not block a separately selected local
subscription import or an operation that needs no stored credential.

The old Python vault distinguished missing/empty storage and displayed names
and types. Its `add` prompt took a hidden value but defaulted to a generic bearer;
it was not subscription acquisition. Preserve the first property and repair the
ambiguity rather than simply copying the old value prompt.

| Former Python, `2d5b3a14` | Proposed current command |
|---|---|
| `safeyolo vault list` → `No vault found. Create one with: safeyolo vault add <name>` | `safeyolo credentials list` → the absent-store transcript below; no placeholder or angle-bracket name to invent. |
| Existing store → `Vault is empty.` | Empty vault plus directly usable add/import actions. |
| Populated `Vault Credentials` table with `Name`, `Type` | Compact name/kind/source inventory; no secret values or extra manual. |
| `vault add NAME` → hidden `Credential value:` | Establish key/token/subscription purpose before hidden input. |

```text
$ safeyolo credentials list
No vault configured.
Add an API key or token: safeyolo credentials add
Import an existing subscription login: safeyolo credentials import-client
$ safeyolo credentials add
Credential name: docs
Source: SafeYOLO local vault (saved preference).
Credential kind
  1  API key
  2  Bearer token
  3  Claude or Codex subscription login
  s  Change preferred host source
  q  Cancel
Kind [1/2/3/s/q]: 1
Use an API key issued by the service. Do not enter a password or login file.
API key (input hidden): [hidden input]
Vault storage
  1  Local key - available after restart
  2  Passphrase - unlock the proxy after restart; CLI operations ask again
  d  Protection details
  q  Cancel
Storage [1/2/d/q]: d
Local key: random 256-bit Fernet key at ~/.safeyolo/data/credentials.key.
The vault and key are private host files (0600).
Anyone with both files can decrypt the credentials.
Passphrase: no stored unlock passphrase; explicit unlock is needed after restart.
Storage [1/2/d/q]: 1
Stored docs (API key).
$ safeyolo credentials list
NAME  KIND     SOURCE
docs  API key  Local vault
$
```

Storage is selected at the first valid write. Secret input is kept only in
memory until storage commits; cancellation discards it. Report permissions only
after checking the created files. Do not call Fernet AES-256. An empty value prints `API key is empty. Enter a value, or press Ctrl-C to cancel.`
with no write. A blank
credential name prints `Enter a credential name, or q to cancel.` Names and
explicit `--type` remain generic; the name `claude` never establishes provider
or credential type. Kind 2 changes only the label and explanation to
`Bearer token` / `Use the token issued for the intended service.` Kind 3 transfers
to the supported import guide without reading a generic secret.

`s` at the kind prompt opens the same state-aware source choice used during
onboarding, then returns to the kind prompt. A valid explicit selection replaces
the instance preference; cancellation preserves it.
When no onboarding preference exists, `add` uses that choice before reading a
secret. For a usable saved 1Password preference, the corresponding prompt is
`Source: 1Password (saved preference).` The same kind selection collects a
reference for a key/token; no pasted secret is requested. Kind 3 retains the
explicit local-vault subscription requirement. An explicit
`reference --provider onepassword` selects that
operation's source without silently changing the instance preference.

The storage-only operation has a distinct result:

```text
$ safeyolo credentials init
1Password key/token source: unavailable (op CLI not installed).
Vault storage
  1  Local key - available after restart
  2  Passphrase - unlock the proxy after restart; CLI operations ask again
  d  Protection details
  q  Cancel
Storage [1/2/d/q]: 1
Vault ready. No credentials stored.
$ safeyolo credentials list
Vault is empty.
Add an API key or token: safeyolo credentials add
Import an existing subscription login: safeyolo credentials import-client
$
```

Do not initialize storage during installation, provider discovery, source
selection, list or help. `init` on existing storage prints its current protection
and whether it is empty; it neither changes protection nor inserts a credential.
An unavailable encrypted file is not an empty vault:

```text
$ safeyolo credentials list
Could not open the vault: ~/.safeyolo/data/credentials.enc is unavailable.
Stored credentials are unknown. Restore the selected vault file before retrying.
$ safeyolo credentials list
Vault locked (passphrase).
Enter the vault passphrase (input hidden): [hidden input]
Incorrect passphrase. The vault is unchanged.
Retry passphrase, or q to cancel: q
Vault remains locked.
$
```

The second command is a separate locked-vault scenario, not an inference that a
missing file became locked. No automatic local-key fallback or format conversion
occurs. For noninteractive first writes without a storage mode, fail with
`Select --storage local or --storage passphrase for the first write.` Hidden
input is not attempted. `--stdin`, `--value-file`, `--value-env` and
`--passphrase-file` retain their existing purpose; a missing/empty/unreadable
source names the source and leaves the credential unchanged. No value is put
in argv or included in an error.

### Passphrase restart and partial completion

```text
Storage [1/2/d/q]: 2
New passphrase (input hidden): [hidden input]
Repeat passphrase (input hidden): [hidden input]
Vault ready. No credentials stored.
$ safeyolo start
Proxy ready.
$ safeyolo credentials unlock
Vault passphrase (input hidden): [hidden input]
Vault unlocked for the running proxy until lock or restart.
$ safeyolo credentials lock
Vault locked for the proxy. Active connections are unchanged.
$
```

Mismatch prints `Passphrases do not match. Storage was not created.` and offers
the same two hidden prompts again or `q`. If offline storage succeeded but the
proxy unlock failed, report exactly `Credential saved. Proxy unlock failed;
run safeyolo credentials unlock after the proxy is ready.` Do not repeat the
write. CLI reads/writes still need their own passphrase; a proxy unlock is not
a persistent CLI unlock. Starting the proxy never waits for a vault unlock.
Only operations needing the stored credential fail while it is locked.

### Subscription import and onward use

These are supported, readable file-backed host-login inputs, on the host. A file
inspection does not call the provider or prove validity. No personal login is
copied into a test venue.

```text
$ safeyolo credentials import-client
Import an existing coding-agent subscription login
  1  Claude - supported host login found (account identity unavailable)
  2  Codex - supported host login found for sam@example.test
  q  Cancel
Client [1/2/q]: 1
Save as [claude-main]:
Import the selected host login into the vault?
  The original file stays unchanged.
  Refresh-token rotation may require other users of that file to sign in again.
Import? [y/N]: y
[storage choice appears only if not yet selected]
Stored claude-main (Claude subscription).
$ safeyolo agent auth demo
demo - Claude Code, stopped
Authentication: not configured
  1  Host credentials
  2  Sandbox login - readable by the agent
  q  Cancel
Authentication [1]:
Claude credentials - host
  1  claude-main  Subscription login
  i  Import another supported host login
  b  Back
  q  Cancel
Credential [1/i/b/q]: 1
demo may use claude-main for Claude inference until revoked or replaced.
Provider credentials stay on the host; the guest receives a scoped service token.
Authorize and save? [y/N]: y
Host authentication saved and authorized for demo.
Start: safeyolo agent start demo
$
```

If only one compatible entry exists, it is shown but not silently selected as
new authorization. Additional entries get stable numbered choices with safe
account labels when known. Incompatible entries do not appear in the selection.
An explicit import retains its existing `NAME --client --auth-file` syntax.
Guided missing-input selection is the smallest adaptation to the existing owner,
not a new import or sign-in mechanism. No readable supported source produces:

```text
No supported host subscription login found.
SafeYOLO cannot acquire a fresh host subscription login here.
  f  Select an existing login file
  b  Back
  q  Cancel
Choice [f/b/q]: f
Host login file: /home/sam/private/login.json
Unsupported Claude login file. Nothing imported.
Host login file (q to cancel): q
Import cancelled. Existing credentials are unchanged.
$
```

The bare `import-client` guide supplies missing NAME/client/file through the
existing importer. Bare `reference` similarly collects its missing name and
1Password reference through the existing reference owner. These are guided
argument-completion adaptations for observations 07/12/13; they introduce no
new authentication acquisition or command family. A complete explicit command
does not repeat its already supplied source choices or ask again to store it.

A valid file is checked before import consent. It must not be a directory,
keychain reference or arbitrary password file. Unreadable files get
`Cannot read the selected login file. Check its ownership and permissions.`
No suggestion tells a user who rejected host installation to install the full
client merely to make this prompt pass. They can provide an existing supported
source, configure separately billed API-key access through its supported client
or service route, choose sandbox login
explicitly, or quit with host custody unchanged.

Generic OAuth renewal remains an explicit different operation. Its scoped help
lists `--value-file`, `--refresh-token-file`, `--token-url`, optional `--client-id`,
`--client-secret-file` and `--expires-at`; none is presented as acquiring a fresh
Claude/Codex subscription. Missing required renewal inputs are diagnosed before
reading a token. The existing Codex guest-login adoption is also distinct:

```text
$ safeyolo credentials import-codex codex-demo --agent demo --auth-file /home/sam/private/codex-login.json --scope run
Codex login adoption recorded for demo's current verified run.
Guest login custody is unchanged. This is not a host-gateway subscription import.
$ safeyolo credentials remove docs
Removed docs from the vault.
$ safeyolo credentials remove docs
No credential named docs. Nothing removed.
$
```

`import-codex` does not copy or replace guest login state. A missing verified run
refuses `--scope run`; persistent adoption uses its actual recorded expiry and
replacement/removal rules. Explicit credential approval still uses the current
fingerprint/destination owner; ordinary humans review it in watch. `remove`
does not imply provider-side revocation or undo a secret already disclosed.

When changing custody from retained guest authentication, the stopped-agent
requirement stays explicit:

```text
$ safeyolo agent auth demo --auth host-vault
Stop demo before changing authentication: safeyolo agent stop demo
$ safeyolo agent stop demo
demo stopped.
$ safeyolo agent auth demo --auth host-vault
demo has retained Claude login files in its private home.
Removing them does not revoke copies the agent may already have read.
Remove these files and continue with host credentials? [y/N]:
Authentication unchanged. Retained guest login kept.
$
```

`d` at that decision lists the exact conflicting files. The explicit
`--remove-guest-auth` option remains available. A saved host configuration with
uncertain service-authorization outcome reports `Host configuration saved;
authorization outcome unknown. Inspect: safeyolo agent auth demo --json`.
The guide first reconciles the existing authorization before offering a further
effect. Gateway restart/invalidation requires a stopped/relaunched client to
fetch a fresh scoped token; prior task effects are inspected before any task
retry. Saved configuration, service authorization, provider acceptance and a
completed model task remain separate observations.

### 1Password source readiness

1Password is a host source for supported API keys/bearer tokens. Its reference
metadata still uses local encrypted storage. Native subscription import and
renewal use that local vault; 1Password is not offered as a subscription-renewal
backend. Discover `op` and usability in the actual proxy environment without
printing or fetching a secret just to test readiness.

```text
$ safeyolo credentials reference
Host credential source
  1  Local vault
  2  1Password - unavailable (op CLI not installed)
  q  Quit
Source [1]: 2
1Password needs the host op CLI and authentication usable by the proxy.
q  Quit and install op yourself
Choice [q]: q
No source or vault was created.
Resume: safeyolo credentials reference
$
```

The first-run source screen is also used during onboarding in section 3.
It is not a storage-type choice during installation or every proxy start.
If the source screen was entered from launch, replace the reference-specific
ending after a source selection with `Onboarding cancelled. Preferred source kept;
no vault created.`
and `Resume: safeyolo agent launch` for that same project. The next invocation
re-detects readiness. When installed
but not usable:

```text
1Password: installed; proxy authentication unavailable.
Use a scoped service account on an unattended host, or supported desktop access.
Manual sign-in can expire. SafeYOLO will not install or sign in for you.
q  Quit and configure host authentication
Choice [q]: q
Reference not saved.
$
```

When usable, the supported reference path is concrete:

```text
$ safeyolo credentials reference docs --provider onepassword --reference op://Development/Docs/api-key --type api_key
1Password: usable by the proxy.
[local metadata-storage choice appears only if absent]
Stored docs (1Password reference).
$ safeyolo credentials list
NAME  KIND     SOURCE
docs  API key  1Password: Development / Docs / api-key
$
```

An installed CLI alone is not labelled usable. An unavailable provider never
falls back to a pasted key or another vault automatically. `credentials provider
--executable /usr/local/bin/op` reports `Provider executable saved. Restart the
proxy to use /usr/local/bin/op.` It does not restart or install anything.
Reference resolution after authorization remains separate from a valid provider
login. Expired authentication reports the selected source and retains the
reference for repair.

The saved preferred source is reused on compatible subsequent key/token writes.
The 1Password source never becomes a local subscription-renewal backend by
preference alone. On the guided usable `reference` path, missing inputs are
collected exactly as follows, then handled by the same reference owner:

```text
$ safeyolo credentials reference
1Password: usable by the proxy.
Credential name: docs
1Password reference (op://VAULT/ITEM/FIELD): op://Development/Docs/api-key
Credential kind
  1  API key
  2  Bearer token
  q  Cancel
Kind [1/2/q]: 1
Stored docs (1Password reference).
$
```

Empty/invalid references print `Enter op://VAULT/ITEM/FIELD, or q to cancel.`
and preserve the existing record. No 1Password secret is printed to verify
readiness. If reference metadata needs first storage, the same storage choice
precedes `Stored`; if an entry would be replaced, the existing owner reports
that exact replacement rather than silently changing the selected account.

## 5. Agent identity, lists, control and recovery

### Names, collisions and rename

The workspace basename supplies the ordinary readable name. Existing name
validation and durable identity remain. Explicit valid names are kept exactly.
A real collision is explained before an effect:

```text
$ safeyolo agent launch /home/sam/other/demo
demo already belongs to ~/projects/demo.
No agent or workspace was changed.
Use another name: safeyolo agent launch ~/other/demo --name demo-review
$ safeyolo agent launch --name Demo_Review
Invalid agent name: Demo_Review.
Use 1-63 lowercase letters, digits or hyphens; start and end with a letter or digit.
$ safeyolo agent rename demo-0123456789ab demo
Stop demo-0123456789ab before renaming: safeyolo agent stop demo-0123456789ab
$ safeyolo agent stop demo-0123456789ab
demo-0123456789ab stopped.
$ safeyolo agent rename demo-0123456789ab demo
Renamed demo-0123456789ab to demo.
$
```

The renamed agent retains its durable identity, home, configuration and grant
references. If `demo` already exists, refuse with `Name demo is already in use.
Neither agent was changed.` Saved Lab or approved Factory name bindings are not
silently edited: name their owner and refuse only that rename. Do not suggest
creating a replacement agent. If several saved agents match one workspace,
show their readable names and harnesses once, then `Agent [1/2/q]:`; no default
or hash suffix is invented.

### List and status

This populated fixture has a deliberately kept-running sandbox after its coding
client exited. The ordinary stop-on-success case follows below.

```text
$ safeyolo agent list
NAME  PROJECT          HARNESS  SANDBOX  AGENT
demo  ~/projects/demo  Claude   running  exited
$ safeyolo agent status demo
demo - sandbox running; coding agent exited (0); terminal exited.
Guest control: ready
$ safeyolo status
Instance: ~/.safeyolo
Proxy: ready
Agents: 1 running sandbox; 0 running coding agents
$
```

Populated lists stop at the table: no setup-script path, launcher internals or
unsolicited status/diagnostic manual. Empty inventory instead prints
`No agents configured.` and `From your project directory: safeyolo agent launch`.
A failed inventory in the unreadable-agent-directory scenario prints
`Could not read agent inventory: permission denied reading ~/.safeyolo/agents.`
It cannot claim an empty installation. Other failures retain their own sanitized
source and cause instead of that fixture's permission error.
Human and JSON views retain stopped, unavailable, unknown and starting states.
If the proxy is absent, `status` says `Proxy: stopped` only with verified stopped
evidence; otherwise `Proxy: not verified running`. It suggests `doctor` once
when needed, without repeating the same instance read failure for every agent.

For the empty-instance scenario, redirected human output stays human and
explicit JSON remains complete:

```text
$ safeyolo agent list > agents.txt
$ cat agents.txt
No agents configured.
From your project directory: safeyolo agent launch
$ safeyolo agent list --json
{
  "agents": [],
  "root": "/home/sam/.safeyolo"
}
$
```

### Normal exit, deliberate detach and failure

For an ordinary interactive launch, intentional normal native-client exit stops
that launch's owned sandbox, preserves home/workspace and returns quietly to the
invoking shell. The lifecycle owner verifies cessation; a returned prompt alone
does not prove it. Observation 21 supersedes observation 18's earlier instruction
to leave the ordinary sandbox running. No host-control menu or hypothetical
failure guidance appears on successful exit:

```text
[Claude exits normally with status 0; its ordinary owned sandbox stops]
$ safeyolo agent list
NAME  PROJECT          HARNESS  SANDBOX  AGENT
demo  ~/projects/demo  Claude   stopped  exited
$ safeyolo agent start demo --foreground
[restart the same agent with retained home/workspace and saved authentication]
[handoff to native Claude Code]
$
```

Verified Python history is narrower than a blanket “Python always stopped”. At
[ae0b65bbe5aade88d438e674f4b02e9436a695db, `_run_agent`](https://github.com/craigbalding/safeyolo/blob/ae0b65bbe5aade88d438e674f4b02e9436a695db/cli/src/safeyolo/agent_lifecycle.py#L491),
the interactive launcher executes outside setup/launch locks and calls
`stop_agent_by_name` only when that invocation returns 0 (lines 548–554).
Failed/interrupted commands retain the sandbox for diagnosis. Background and
supervisor launchers own their lifetime separately from an attach client. By
Python `2d5b3a14ed141fd48c718501659ab4337543f83d`, `start_native_agent`
(lines 279–300) delegates to native `agent start --foreground`; that Python
wrapper itself contains no stop-on-exit action. The proposed default follows
the explicit current instruction and recovers the earlier ordinary interactive
behavior without imposing it on persistent launchers.

**Small lifecycle adaptation required by observation 21:** expose
`--keep-running` on guided launch and foreground start. It applies to that
owned run, and does not rewrite a saved lifecycle. Deliberate saved continuous,
scheduled, supervised or background ownership remains authoritative. Ordinary
launch help explains: `--keep-running  Keep this sandbox after a normal coding-agent exit.`
This option is proposed here; no parser is changed yet.

```text
$ safeyolo agent launch --keep-running
[reuse demo's saved harness/authentication and hand over quietly]
[Claude exits normally with status 0]
$ safeyolo agent status demo
demo - sandbox running; coding agent exited (0); terminal exited.
Guest control: ready
$
```

The populated list example above represents this deliberately retained sandbox,
not the new ordinary default. Detached viewers, lost operator connections and
interrupted attachments leave the healthy run intact. Reattachment carries the
original lifecycle choice; it cannot reclassify the sandbox from its window name.
An uncertain or failed harness exit does not trigger the normal-success stop.
No saved home, workspace, service grant or definition is deleted by exit.

Known independent service/workload use must not be silently interrupted. For
an independently supervised `demo`, refusal of automatic stop reports:

```text
demo remains running: its supervised workload owns the sandbox lifecycle.
To stop it deliberately: safeyolo agent stop demo
$
```

An actual failed ordinary stop reports:

```text
Claude Code exited normally, but sandbox demo could not be stopped.
Sandbox state is unknown; saved home and workspace are retained.
Inspect: safeyolo agent diag demo
$
```

Do not claim stopped, create another sandbox, delete retained runtime evidence
or repeatedly send stop after an uncertain reply. Inspect the original stop and
current run through the existing lifecycle owner. Later acceptance must observe
the actual runtime/resource cessation, retained files and same-agent restart.

For intentional approval review, default tmux `Ctrl-b`, then `d`, detaches from
the managed coding terminal. SafeYOLO prints only:

```text
demo detached; coding agent still running.
Review requests: safeyolo watch
Return: safeyolo agent attach demo
$ safeyolo watch
[the section 6 interaction]
$ safeyolo agent attach demo
[return to the same coding terminal]
```

From an enclosing operator tmux, `Ctrl-b`, then `b`, then `d` delivers the default
inner detach sequence. This instruction is in attach/launch help and is shown
on request; it is not appended to every successful launch. Invoking-window
naming remains best-effort: a missing tmux pane cannot block attachment.
User-set window titles are preserved. Managed windows and guest hostname use
`demo`; automatic shell title updates must not collapse all agent names.

An actual failed client exit remains visible across the handoff:

```text
Claude Code exited with status 1. Sandbox demo is still running.
Inspect: safeyolo agent diag demo
$
```

Failure to attach says `Could not attach to demo: coding terminal unavailable.`
and `Inspect: safeyolo agent diag demo`. It never flashes and clears the error.
Host controls are deliberately available through `safeyolo inspect --agent demo`,
not imposed after exit. A missing agent error uses the supplied human name and
one correct discovery action: `No agent named demo. List agents: safeyolo agent list`.

### Useful diagnostics

`status` is a short state read. `diag`/`diagnostics` reports the existing independent
observations and limitations; it adds no redundant probe merely to look longer.

```text
$ safeyolo agent diag demo
demo - diagnostics
  Sandbox       running       Current runtime observation
  Guest control ready         Private guest control responded
  Coding agent  running       Current launch observation
  Terminal      running       Managed coding terminal observed
  Proxy         ready         This instance's proxy observation
  Shell         available     Derived from Linux exec/control evidence;
                              no separate shell probe
$
```

With a corrupt retained runtime record and unavailable control:

```text
$ safeyolo agent diag demo
demo - diagnostics
  Sandbox       unknown       Cannot read its retained runtime record
  Guest control unavailable   No verified control connection
  Coding agent  unknown       Current process not established
  Terminal      unavailable   No verified coding terminal
  Proxy         ready         This instance's proxy observation
  Shell         unavailable   Derived from Linux exec/control evidence;
                              no separate shell probe
The sandbox has not been proved stopped. Saved files were not changed.
Inspect guest-control recovery: safeyolo agent recover demo
$ safeyolo agent recover demo
Guest control recovery failed: no response from demo.
Sandbox state remains unknown. No replacement sandbox was started.
Inspect the retained observations: safeyolo agent diag demo --json
$
```

A successful recovery reports `Guest control for demo recovered.` It does not
claim the coding terminal or provider recovered. macOS reports its actual
private-control/shell transport, relevant VMcore/KFENCE observations and
limitations when selected; Linux does not claim that VZ evidence exists.
`agent diag demo --hang` and its relays/dump/cancel controls retain bounded
platform-specific help and outcomes. Unsupported hosts get the actual platform
limitation, not a fictional failed probe. `diagnose` reads policy/audit availability;
`doctor` tests the instance. Their distinct reports are in section 10.

### Save, run, stop and remove

```text
$ safeyolo agent add review ~/projects/demo --harness codex --no-run
[first setup/workspace consent, with review and Codex substituted]
Saved review; stopped.
$ safeyolo agent config review --memory 4096
review: memory saved as 4096 MiB for the next sandbox start.
$ safeyolo agent config review
review - saved settings
  Project: ~/projects/demo
  Harness: Codex
  Memory: 4096 MiB
  Extra mounts: none
$ safeyolo agent start review -d
review started in the background.
$ safeyolo agent shell review -c 'pwd'
/workspace
$ safeyolo agent stop review
review stopped.
$ safeyolo agent stop review
review is already stopped.
$ safeyolo agent remove review
Remove review and its private home?
The shared project ~/projects/demo will be kept.
Remove? [y/N]:
review kept.
$ safeyolo agent remove review --keep-home
Remove review's saved definition and runtime? Its private home will be kept.
Remove? [y/N]: y
review removed; private home kept.
$
```

`add` without `--no-run` proceeds to its selected launcher. `--sandbox-only`
starts the sandbox without claiming a coding agent is running. `start`/`run`
reuse the saved binding from any working directory. Foreground start hands over
quietly; detached start needs the one background-result line. `create` saves
without starting; `configure` changes the same native saved settings. The hidden
`retire` spelling preserves its existing keep-home semantics without becoming
the ordinary discovery path. Noninteractive removal requires its existing
`--yes`; cancellation never deletes. Cleanup refuses live owners and names
the remaining live state. It does not relabel an unknown owner as dead.

For live settings, say what actually changed rather than just “saved”:

```text
$ safeyolo agent mount demo /home/sam/reference:/reference:ro
Mounted ~/reference read-only at /reference in demo.
$ safeyolo agent unmount demo /reference
Unmounted /reference from demo.
$ safeyolo agent mounts add demo /home/sam/reference:/reference:ro
demo: mount saved for the next sandbox start.
$
```

`config --add-mount|--remove-mount|--clear-mounts`, folder, harness-argument,
launcher, memory, nested-Docker and native crash-setting changes retain their
current scope and validation. Show the changed setting and whether it applies
now or at next boot; do not dump the full agent record. Host defaults from
`agent config` without a name are labelled `Host launcher defaults` and never
presented as an agent's active setting. Unowned workspace refusal identifies
ownership and the explicit existing override; it does not weaken creation modes.

Scheduled lifecycle actions distinguish schedule adoption from a running agent:
`agent lifecycle demo status` shows saved schedule, active adoption, next event
and last result. Configure reports saved/adopted separately; pause stops future
starts, not an already running sandbox. Resume restores only the authorized
schedule. No schedule is deployed by this proposal.

## 6. Review requests directly and return to monitoring

### Former Python beside the proposed interaction

The Python `handle_approval` at `2d5b3a14`, lines 1824–1886, called
`format_approval_request(event)` immediately and then read `Action (a/d/l):`.
It did not require a separate numbered queue selection. Its `a` added a shared
persistent credential permission. Its blank input deferred. The directness is
retained; the implicit broad grant is replaced by the current distinct choices.

| Former Python sequence | Proposed current sequence |
|---|---|
| Request arrives → formatted request → `Action (a/d/l): a` → `Approved - ...` → monitoring | One actionable request → complete concise review below → visible scope key → canonical result verification → quiet monitoring. |
| `a` selects shared persistent permission | `a` selects the explicitly displayed current-run permission; `p` selects all-agent persistent permission only when actually offered. |
| `d` / `l` directly deny/defer | `d` / `l` directly deny/defer; no queue-selection prelude. |
| Old success feedback names a fingerprint | Latest instruction requires quiet verified approval success; audit retains the full result. |

This is the whole interaction, not merely a key mapping. The old implicit
permission and repeated success narration are not copied.

### Zero, then one actionable request

The operator detached deliberately as in section 5. The selected instance's
approval read succeeds with no entries, then a connector request arrives:

```text
$ safeyolo watch
Watching for requests... (q to quit)

demo -> mcp-proxy.anthropic.com
Observed: GET /mcp, HTTPS port 443; 1 blocked request
Credential: Anthropic-pattern value in Authorization; account and origin unknown
Permission: this credential to this host, all ports, methods and paths.
Deny: the failed request stays blocked; its effect on the coding task is unknown.
  a  Allow for demo's current run
  p  Allow for all current and future agents until removed
  d  Deny this request
  l  Later
  e  Details
  q  Quit
Choice [l]: a
[verify the canonical applied decision; resume monitoring without success output]
```

There is no banner, pending-count header, `1` selection or additional approve
confirmation. `a` never means ask for context. Observed method/port/path are
distinct from the broader permission. The initial text includes the material
all-agent lifetime without repeating two paragraphs. Network and service controls
remain; the details screen says so. A changed token is a different credential.
No account, OAuth type or connector intent is inferred from host/fingerprint.
The method/path here are a controlled example, not a reconstruction of Craig's
uncaptured connector request.

When system evidence identifies the failed Claude Docs connector and separately
shows that model inference remains available, replace that primary denial line
with `Deny: Claude Docs stays disconnected; model inference remains available.`
Do not make the operator open details to learn this known consequence. An agent's
explanation alone is labelled untrusted and cannot establish that fact. If only
the blocked request is known, retain the first screen's explicit task uncertainty.
Every other approval kind follows the same rule: show the known blocked action
and affected feature before its keys; do not promise unrelated work succeeds.

The initial key is `a` only when the displayed grant is unambiguous. For one
offered scope it displays `a` and that scope. For network requests, use the
offered agent/host/port scope rather than credential all-host wording. The current
owner supplies options; unavailable choices are omitted. No current-run option
is invented for a request that does not offer one.

No arrivals after startup produce no more text. Ctrl-C/EOF/`q` exits to the shell
without changing pending requests. `watch --once` is read-only and prints
`No pending requests.` for a successful empty read, then exits. That text is
not used for an unavailable read:

```text
$ safeyolo watch
Could not load requests for ~/.safeyolo: proxy unavailable.
Pending requests are unknown.
  r  Retry this instance
  q  Quit
Choice [q]: q
$
```

### Details, context, denial and deferral

Details are requested, not automatically appended. In this single-request
fixture the context route was available when drawn and became unavailable before
use. If the route is already known unavailable, omit its action:

```text
Choice [l]: e
Request #1 - demo
  Observed: GET https://mcp-proxy.anthropic.com:443/mcp
  Detection: Anthropic pattern in Authorization
  Account, credential origin and purpose: not established
  Request state: failed with approval required; no request is waiting for replay
  Allow this run: exact credential and host; demo's current run only
  Allow persistently: exact credential and host; all present/future instance agents
  Both allow options cover all ports, methods and paths at that host.
  Network and service controls still apply.
  Deny: record refusal; add no permanent policy-deny rule
  Later: leave pending; grant nothing
  Approval does not retry the failed connector call.
  c  Ask the agent for context
  i  Show identifiers and retained evidence
  b  Back
Details [b]: c
Agent context unavailable: no usable context-delivery route.
The displayed approval choices remain available.
Details [b]:
Choice [l]: d
Denied.
[resume monitoring]
```

If context delivery exists, `c` submits the existing fixed question and displays
`Context requested. Approval unchanged.` A later `c` reads the existing exchange,
not another open request. Display `Agent explanation (untrusted):` above any
reply. A timeout says `No reply received. Approval unchanged; you can still decide.`
Explanation cannot change the system-derived permission. An unavailable context
action is not advertised as ready; in the example it returns the failed route
read explicitly rather than hiding it. `i` alone shows full canonical approval,
option and evidence references with the selected instance carried into any
emitted command. The primary view never requires those identifiers.

Blank input or `l` leaves the request pending. It prints `Left pending.` once
and resumes monitoring without redisplaying that same unchanged deferred request
in the current watch session. A later watch session can present it again.
Invalid input prints `Choose a, p, d, l, e or q.` and changes nothing. Deferred
or invalid input cannot pick persistent scope. Denial says nothing about
stopping unrelated service work. The native audit records the actual decision.

### Multiple requests, new arrivals and stale state

Stable numbers belong to canonical requests for the whole watch session. They
are never reused or renumbered when another request disappears.

```text
$ safeyolo watch
Requests
  1  demo    Credential -> mcp-proxy.anthropic.com
  2  review  Network -> packages.example.test:443
Review [number/l/q]: 1
demo -> mcp-proxy.anthropic.com
Observed: GET /mcp, HTTPS port 443; 4 blocked requests
Credential: Anthropic-pattern value in Authorization; account and origin unknown
Permission: this credential to this host, all ports, methods and paths.
Deny: the failed requests stay blocked; their effect on the coding task is unknown.
  a  Allow for demo's current run
  p  Allow for all current and future agents until removed
  d  Deny this request
  l  Later
  e  Details
  q  Quit
Choice [l]:
Left pending.
review -> packages.example.test:443
Observed: HTTPS connection; 1 blocked request
Permission: review may connect to this host and port.
Deny: this connection stays blocked; no new network access is granted.
  a  Allow for the current run
  p  Allow for review until removed
  d  Deny this request
  l  Later
  e  Details
  q  Quit
Choice [l]: a
[verify applied decision; quietly monitor, leaving request 1 pending]
```

Only the selected request is reviewed. If another arrives while the operator
is reading, print `1 more request waiting.` once without changing the displayed
keys, request or scope. Equivalent retries update the grouped count on the next
deliberate redraw; they do not flood the terminal or alter authority. After the
current decision, present one remaining actionable request directly; if several
remain, show their stable-number list. No automatically selected different
request can consume an already entered decision key.

The owner re-reads current canonical content and effective access before every
decision. A stale selection never changes a different request:

```text
Choice [l]: a
Request #1 changed since review. No decision was applied.
  r  Review its current permission
  l  Leave pending
  q  Quit
Choice [l]: r
[render request 1's complete current summary and offered choices again]
Choice [l]:
Left pending.
```

If another reviewer already decided it, display
`Request #1 is already resolved. No decision was sent.` and continue to ready
requests. A failed current-state read disables mutation and offers `r`/`l`/`q`.
The previous rendered screen is never treated as fresh authority.

### Failed, uncertain or unapplied decisions

```text
Choice [l]: a
Approval result unknown: reply lost.
Checking the original decision...
Decision still unknown. No new decision was sent.
  r  Inspect the original decision again
  l  Leave it for recovery
  q  Quit
Choice [l]: r
[canonical read proves the original decision applied; quietly resume monitoring]
```

If the read proves it did not apply, display
`Decision was not applied. Review the current request before deciding again.`
and the stale-review choices above. A canonical failure displays its specific
sanitized reason once and retains the same target. If approval was stored but
activation failed, display `Decision saved; permission not active.` plus the
owner's exact recovery, for example `Policy reload failed. Check: safeyolo doctor`.
Do not call that approved access. No retry is inferred from an approval notice,
connection recovery or missing acknowledgement. The original operation is
retained internally; the operator does not invent an operation ID.

### Connector continuation and other approval kinds

When safe evidence establishes that this is the failed Claude Docs connector,
agent guidance in the native client is:

```text
Claude Docs could not connect: SafeYOLO approval is required.
On the host: safeyolo watch
After deciding, reconnect Claude Docs in Claude. The failed request was not replayed.
```

For a selected non-default instance, the host command includes that actual
selector. Do not send the user through `inspect`, an event ID and a second
approval list to discover `watch`. Successful inference does not establish a
successful connector reconnect. The reconnect outcome must be observed in the
client and retained evidence; this proposed transcript makes no runtime claim.
For unclassified evidence, say `An unidentified credential needs review.` rather
than asserting it is Docs or an OAuth credential. A provider 429 reports the
observed response origin when known; an unknown origin stays unknown. A delayed
Codex decision does not mean its old login request remains in flight. Preserve
saved login and inspect actual task effects before a supported client retry.

For observation 24, native Codex's device-code flow and subsequent workspace
routing are separate states. The observed timeout is not evidence that no login
was saved. The proposed recovery preserves the existing agent/home and directs
the operator straight to the pending decision:

```text
[native Codex device-code sign-in in codex-demo]
workspace routing discovery timed out
[deliberate detach; no automatic sandbox stop]
$ safeyolo watch
codex-demo -> chatgpt.com
Observed: GET, HTTPS port 443; 2 blocked requests; request path unavailable
Credential: unknown_secret in Authorization; account, type and origin unknown
Permission: this exact credential to this host, all ports, methods and paths.
Deny: these requests stay blocked; routing impact is unknown. Saved login is kept.
  a  Allow for codex-demo's current run
  p  Allow for all current and future agents until removed
  d  Deny this request
  l  Later
  e  Details
  q  Quit
Choice [l]: p
[verify the exact decision applied; quietly monitor]
q
$ safeyolo agent stop codex-demo
codex-demo stopped.
$ safeyolo agent launch --name codex-demo
[inspect/reuse the retained login; resume Codex without another device-code flow]
```

This fixture deliberately selects the reported persistent option after showing
its all-agent consequence. Persistent approval is not prescribed as a general
login repair. A current-run grant cannot be carried across a sandbox restart;
re-read actual authority for the resulting run rather than widening it.

The stop/relaunch commands are the proposed recovery, not a reconstruction of
unrecorded commands in Craig's session. Before suggesting another sign-in, launch
inspects the retained login. A found login is reused; provider validity remains
unknown until its request succeeds. If the read is unavailable, report that
uncertainty without deleting the file or treating it as missing. If no login was
saved, offer the explicit native guest sign-in from section 3.

Different exact fingerprints can require distinct decisions. A later request
does not prove that the same fingerprint was blocked again. Requested details
compare canonical safe identities, current run and decision/HTTP timing; they do
not display secret values or infer a credential type from `unknown_secret`.
The normal `p` key works for the displayed persistent option. An approval does
not initiate a new Codex login, prove provider sign-in success or replay a failed
request. If another decision is pending, show that actual request with the same
short interaction rather than repeatedly instructing device-code sign-in.

The operator reported that relaunching the existing agent after the approvals
worked without further device-code authentication. That supports the recovery;
the timeout and repeated-approval causes remain unconfirmed. This document does
not invent a root cause or broaden credential permission to avoid investigation.
Later installed first-use acceptance must include the actual fresh device-code,
delayed-decision and retained-login recovery path and the ordinary successful
path. It must aim to reach routing readiness without needing the recovery
relaunch. No personal login or new live model request is used to draft this text.

The same watch sequence presents service capability, contract binding,
risky-route, policy-change/snapshot, diagnostic-disclosure, Coord and operator
actions. Their summary contains the actual target and offered effect instead
of credential wording. For a service risk approval, for example:

```text
demo -> notes / delete-note
Effect: DELETE /notes/123 for the selected notes account.
Deny: this deletion stays blocked; denial does not undo earlier changes.
  a  Allow once
  s  Allow for this session
  p  Remember this route permission
  d  Deny
  l  Later
  e  Details
Choice [l]: l
Left pending.
```

Only offered lifetimes appear. A service risk choice does not grant service
access or a credential. Diagnostic disclosure names the exact selected files,
fields, audience and retention; narrowing through the existing control creates
a re-reviewed candidate. Coord approval names the actual room/permissions and
participants. Policy review uses section 8's concrete authority view, with `e`
for the exact diff. A request without an inline decision control says that
explicitly and links its existing specific action; it is never auto-approved.

Explicit commands remain complete for automation:

```sh
safeyolo approvals list --agent demo --json
safeyolo approvals show '{{APPROVAL_ID}}' --json
safeyolo approvals explain '{{APPROVAL_ID}}' --option '{{OPTION_ID}}' --json
safeyolo approvals approve '{{APPROVAL_ID}}' --option '{{OPTION_ID}}' --json
```

Their complete current records retain authority/concurrency inputs and outcome;
this proposal does not add a scripted short-ID resolver. Human `approvals list`
prints a compact table; empty reads say `No pending requests.` Failed reads say
unknown. `show` uses the same decision facts as watch; `explain` adds requested
supporting interpretation. Reject, ask and context preserve the distinctions
above. `watch --no-follow` reviews the current batch then exits; log-only modes
do not prompt. Nonterminal `watch` without a deliberate snapshot/log mode fails
with `Interactive watch needs a terminal. Use watch --once for a snapshot.`
`--jsonl FILE` remains the explicitly selected retained event stream, not a
different authorization path.

## 7. Open an app through the right access path

The example agent `demo` already runs an HTTP app on guest loopback port 3000.
The operator wants its browser on the host or tailnet. No desktop, peer-support
grant or provider credential is needed to publish that own-guest app.

```text
$ safeyolo agent publish demo --port 3000 --audience local
demo:3000 -> host localhost, expires at {{UTC}}.
Open: {{URL}}
Unlock code: {{UNLOCK_CODE}}
App login is separate.
$ safeyolo agent publications demo
AGENT  GUEST PORT  AUDIENCE  URL      EXPIRES
demo   3000        local    {{URL}}  {{UTC}}
$
```

The host URL is not the remote laptop's localhost. For an existing authenticated
SSH route to `buildbox.example.test`, with local host-publication port 18443 in
this fixture, the laptop command and result are:

```text
laptop$ ssh -N -L 18443:127.0.0.1:18443 sam@buildbox.example.test
[the SSH session remains in the foreground]
```

Open `http://127.0.0.1:18443` on that laptop and enter the returned unlock code.
The CLI carries the actual returned host port into this instruction; it never
guesses the guest port as a host port. No new SSH login or broad firewall change
is implied.

Tailnet publication uses the selected host's existing Tailscale Serve authority:

```text
$ safeyolo agent publish demo --port 3000 --audience tailnet --tailnet-port 18443
demo:3000 -> tailnet, expires at {{UTC}}.
Open: {{URL}}
Unlock code: {{UNLOCK_CODE}}
App login is separate.
$ safeyolo agent unpublish demo --port 3000 --audience tailnet --tailnet-port 18443
Stopped demo:3000 tailnet publication on 18443.
$ safeyolo agent publications demo
No active publications for demo.
$
```

Expiry/stop disconnects only the selected publication and removes its owned
mapping. An unrelated local or tailnet mapping remains. Publishing never
grants outbound network, service, credential or peer-support access.
The separate unlock code is not put in a URL. Actual audience reach, application
login, cookies, redirects and used streaming/WebSocket behavior need later
runtime evidence; a printed URL alone establishes none of them.

Failures retain the selected audience rather than substituting a desktop:

```text
$ safeyolo agent publish demo --port 3000 --audience tailnet
Could not publish demo:3000: this host cannot create a Tailscale Serve mapping.
No tailnet publication was created. Existing mappings are unchanged.
Use the host's authorized Tailscale owner, or choose local publication explicitly.
$ safeyolo agent publish demo --port 3000 --audience local
Could not reach demo's HTTP service on guest port 3000.
Check that the app is running in demo on that port; no publication was created.
$
```

An uncertain Serve reply says `Publication outcome unknown. Inspect: safeyolo
agent publications demo`. Read the original mapping/receipt before creating
another. Do not label a successful empty publication list as a failed read.

### Guest browser and an agent consumer

```text
$ safeyolo agent present demo
[open the existing guest desktop presentation, with its own returned URL/access code]
$
```

`present` is for the browser/desktop running inside the guest, including security
testing; it is not direct publication of port 3000. Guest-browser navigation
uses the guest's own loopback.

For a separate agent consumer, the operator owns both saved agents `demo` and
`review` in this instance. `demo` is kept running deliberately as in section 5,
and its app serves `GET /api/items` on guest loopback port 3000. There is no
existing `demo` service definition or destination rule in this fixture. The
service must be named **demo**, matching the configured hosting agent. A service
named `demo-app` would not select `demo`'s sandbox transport. A descriptive
`Provider: demo` label cannot create that association.

The operator saves this exact nonsecret definition as `./demo.yaml` in their
host editor. No definition is generated or adopted by an agent request:

```yaml
schema_version: 1
name: demo
description: "Demo app hosted by agent demo"
default_host: demo.safeyolo.internal
capabilities:
  browse:
    description: "Read app items"
    routes:
      - methods: [GET]
        path: /api/items
```

Validate before copying it into this installed instance's existing operator
service directory. This example uses the default `~/.safeyolo/services`
directory. If the selected instance sets `gateway_services_dir`, copy to that
directory instead; resolve a relative path against the directory containing
that instance's `config.toml`. `check` is offline; `show` below reads the running
proxy's accepted catalogue, not merely the new file:

```text
$ safeyolo services check ./demo.yaml
Service definition valid: demo. No adoption or access changed.
$ cp ./demo.yaml ~/.safeyolo/services/demo.yaml
$ safeyolo services show demo
demo - Demo app hosted by agent demo
  Source: ~/.safeyolo/services/demo.yaml (active catalogue)
  Destination: demo.safeyolo.internal
  Provider: agent demo
  Capability: browse - GET /api/items
$
```

The catalogue watcher adopts a valid change with policy. If it has not done so,
`show` says `No service named demo in the active catalogue.` and
`Check the definition and catalogue errors: safeyolo logs -e ops.config_error`.
For a malformed edit, the existing last accepted catalogue remains active;
`services check ./demo.yaml` instead prints `Service definition invalid: demo;
capability browse has an invalid route.` for this invalid-route scenario and
exits 1. Correct that route in the host editor, run the same check, recopy
`demo.yaml` to the same watched service directory, and inspect `show` again.
A failed catalogue read says `Service catalogue unavailable:
proxy unavailable.`; restore the selected proxy and read again. None of these
states authorizes `review`, starts `demo`, or falls back to public DNS.

Port access uses the existing host-policy owner. The operator copies the current
policy with `cp ~/.safeyolo/policy.toml ./demo-policy.toml` and adds only these
destination tables in their host editor, keeping every unrelated rule/grant:

```toml
[hosts."demo.safeyolo.internal"]
service = "demo"
egress = "deny"

[hosts."demo.safeyolo.internal:3000"]
egress = "allow"
```

The host-only table selects service `demo` and denies other ports. The port rule
permits network access to this destination on port 3000 for all instance agents;
gateway capability checks still admit only authorized callers and routes. It
does not grant every agent service access. This is the operator's explicit
port decision in this example, not a new default restriction on other services.
The fixture's existing network guard enforces host rules (`controls.network`
enabled, with action `block`); an inactive/audit-only control is not enforcement.
No `--allow-host-network` is used: that would add a broader host-wide permission.

```text
$ safeyolo policy check ./demo-policy.toml
Policy valid: ./demo-policy.toml
$ safeyolo policy apply ./demo-policy.toml
Policy active in this instance.
$ safeyolo services authorize review demo --capability browse
review may use demo / browse at demo.safeyolo.internal.
$ safeyolo services authorized review
SERVICE  CAPABILITY  DESTINATION
demo     browse      demo.safeyolo.internal
$
```

These are complete explicit operator commands; do not add another generic
confirmation. `--capability browse` selects real access and is not an optional
default to discard for brevity. The service is credential-free, so no credential
or account flag is needed. A rejected/stale policy apply leaves the accepted
policy active and directs `safeyolo policy show` before another edit. An unknown
authorization reply prints `Service authorization outcome unknown. Inspect:
safeyolo services authorized review`; reconcile it before reissuing a grant.

The `review` agent discovers its current binding through its own authenticated
Agent API `GET /gateway/services` and obtains its own scoped gateway token in
memory. It requests `GET http://demo.safeyolo.internal:3000/api/items` with that
token through its existing proxy. The gateway checks caller, destination,
capability and route before opening `demo`'s guest port. No provider secret,
peer proxy socket, public publication or peer-support grant is supplied. The
token is never printed in these human reports. A catalogue reload may invalidate
an older token; the consumer rereads its current binding rather than creating
another grant.

Failures keep their actual owner and recovery:

| Observed failure | Recovery using the same inputs |
|---|---|
| `ROUTE_DENIED` / HTTP 403 for another method or path | Use the adopted GET `/api/items`, or have the operator explicitly review the definition change; do not widen routes automatically. |
| Network HTTP 403 for another port | Use port 3000. For a denied port-3000 request, inspect `safeyolo policy show` and its actual matching rule; a service grant cannot override it. |
| `GATEWAY_AUTH_REQUIRED` or `INVALID_TOKEN` / HTTP 403 | Read `review`'s current binding. If absent, the operator inspects `services authorized review` and grants only the intended capability. |
| Provider HTTP 502/503; `demo` is stopped | Read `safeyolo agent status demo`, then deliberately start it with its saved keep-running choice. No ordinary outbound fallback is allowed. |
| Provider port refused while `demo` is running | Check that `demo`'s app listens on guest port 3000; use `safeyolo agent diag demo` for control/transport failure. Recreating the service grant does not start the app. |

If the earlier browser publication expires or is unpublished, this separate
service binding remains until `safeyolo services revoke review demo`. Revoking
that binding preserves `demo`, its definition, the network rule and unrelated
publications. Removing the definition or port rule is a separate operator edit
through the same catalogue/policy owners. A successful declaration/authorization
does not establish a successful application call; later installed proof must
observe that call. Do not invent a universal share command or install graphics
for either gateway access or direct HTTP publication.

## 8. Inspect host packages and retained task access

These are existing operator CLI operations. This section does not prescribe
an agent conversation, a new commissioning journey or a model response.
The host operator already has the selected package and private target
configuration from their existing trusted setup. Offline inspection neither
enrols a target nor invokes a task.

### Validate a package and inspect its authority

In this scenario, `./host-read.json` is a maintained host-operation package
named `host-read`. Its projections are generated on the operator host:

```text
$ safeyolo services generate ./host-read.json > ./host-read-projections.json
$ safeyolo services check ./host-read.json ./host-read-projections.json
Host projections match package host-read. No adoption or access changed.
$
```

`generate` deliberately emits its requested generated document on stdout,
including when redirected. It prints no success narration into that payload.
The one-file check reports `Host package valid: host-read (1 operation).
No access granted; executable behavior unverified.` for this
single-operation package. A mismatch reports `Host projections do not match
package host-read. Regenerate: safeyolo services generate ./host-read.json` and
exits 1; neither file is replaced by the check.

The private `./buildbox.json` configuration records issuer `issuer-demo` and
its existing `read-project` grant. The selected grant permits reading
`/home/sam/projects/demo` on target `buildbox`; the operation has no write or
network authority. Its assessment is derived from that configuration and
known effects, not a coding model's description:

```text
$ safeyolo services assess-host ./buildbox.json issuer-demo read-project
Host authority - buildbox / read-project
  Source: ./buildbox.json; offline configuration
  Files: read /home/sam/projects/demo; no writes
  Network: none
  Persistent effects: none declared; no retained effect history supplied
  Unresolved effects: none reported for the selected operation
Assessment only. Current target state and executable behavior were not verified.
$ safeyolo services assess-host ./buildbox.json issuer-demo missing
Cannot assess missing: selected issuer grant is unavailable.
Inspect the grant in ./buildbox.json; no target operation was attempted.
$
```

The same display accepts the existing `--proposed-grant FILE` and
`--known-effects FILE` inputs. For this scenario, a proposed grant adds write
access to `/home/sam/projects/demo/output`; its literal additional rows are:

```text
  Proposed files: read/write /home/sam/projects/demo/output
  Persistence: written files remain after job cleanup, expiry and cancellation
  File storage: no quota enforced by this grant
```

A supplied retained effect is labelled `Recorded effect: wrote
/home/sam/projects/demo/output/summary.txt at {{UTC}}; current state unverified`.
Without that input the assessment must not claim the file exists or was
removed. Stdout/stderr retention limits, memory limits and execution deadlines,
when present in the selected operation, retain their separate meanings.
A retained-output byte limit never becomes a file-storage quota. Full
structured assessment remains available with explicit `--json`; no target
signing key or credential is displayed. The existing policy review in section 6
handles a separately requested authority change.

### Refresh an existing task credential

Here the saved binding `buildbox-read` is already enrolled and adopted. Only
its credential needs refresh; the existing grant is valid:

```text
$ safeyolo credentials refresh-host-task buildbox-read
Host task credential ready for buildbox-read until {{UTC}}.
$
```

The original signing key, target and enrolment are retained. The expiry stays
within the adopted grant, authority freshness and maximum credential age. No
target work starts and no grant is renewed. For an expired grant, the result is:

```text
$ safeyolo credentials refresh-host-task buildbox-read
Cannot refresh buildbox-read: its adopted grant has expired.
Saved binding and results kept. Review access with the existing policy owner.
$
```

An unavailable owner instead prints `Could not refresh buildbox-read: proxy
unavailable. Saved binding kept. Inspect: safeyolo status` and exits 1. No
credential or enrolment is recreated to conceal that failure. Noninteractive
calls use the same explicit binding and never prompt for a replacement target.

## 9. Inspect and change access without losing its scope

### Policy and ordinary settings

These commands run as the selected instance's operator. A complete explicit
command applies its existing authorized effect; there is no generic new
confirmation around every configuration write.

```text
$ safeyolo policy show
Policy: ~/.safeyolo/policy.toml
Saved: valid
Active: same revision in the running proxy
Network: destinations allowed unless a matching rule restricts them
Unknown credentials: require approval
$ safeyolo policy show
Policy: ~/.safeyolo/policy.toml
Saved: valid
Active: unavailable (proxy stopped)
$ safeyolo config check ./config.toml
Configuration valid: ./config.toml
$ safeyolo policy check ./policy.toml
Policy valid: ./policy.toml
$ safeyolo policy apply ./policy.toml
Policy active in this instance.
$
```

The two `show` calls illustrate separate running/stopped scenarios. Offline
saved-policy inspection remains useful when the Admin API is unavailable. It
does not imply the running proxy adopted a saved edit. Nondefault rules are
summarized from their actual sections: ordered network/credential rules,
named lists, service grants and relevant constraints. Detailed selection remains
in full policy output/explicit JSON. Existing `evaluate FILE REQUEST` is an
offline evaluation, not a live authorization. `capabilities` reports supported
policy features, not granted authority. `assess` and `restore` keep retained
snapshot provenance and prepare any required existing decision; they do not
silently restore policy or spend a quota while explaining it.

Failed apply is concrete:

```text
$ safeyolo policy apply ./policy.toml
Policy was not activated: invalid destination rule on line 12.
The active policy is unchanged. Check: safeyolo policy check ./policy.toml
$ safeyolo policy feeds status
No feeds configured.
$ safeyolo policy feeds refresh domains
Could not refresh domains: source unavailable.
The previous accepted snapshot remains selected; its evidence age is unchanged.
$
```

A saved configuration with failed first refresh is labelled saved, refresh
failed, with its actual next retry. A rollback names the selected retained
snapshot and its age; it is not fresh acquisition. `feeds example`, configure,
status, refresh and rollback remain in `policy feeds` help. Private endpoints
and credential-bearing URLs are withheld from ordinary output.

### Service inventory, authorization and risk

The example instance has a configured `notes` service and `notes-key` credential.

```text
$ safeyolo services list
SERVICE  CAPABILITIES                 SOURCE
notes    read-notes, edit-notes        Operator definition
$ safeyolo services show notes
notes - Notes API
Host: notes.example.test
  read-notes  Read selected notes
  edit-notes  Create and change selected notes
Risky route: delete-note requires its separate route permission.
$ safeyolo services authorize demo notes --capability read-notes --credential notes-key
demo may use notes / read-notes with notes-key.
$ safeyolo services authorized demo
SERVICE  CAPABILITY  CREDENTIAL  ACCOUNT
notes    read-notes  notes-key   default
$ safeyolo services revoke demo notes
notes access revoked for demo. Stored credentials kept.
$
```

The selected host/account and any contract bindings appear when they change
interpretation; no token is printed in the ordinary authorization table.
Explicit credential-output interfaces retain their supported protected purpose;
this document includes no token value. Service authorization is distinct from
credential approval, contract binding and risky-route lifetime. `bind` shows the
bound values and result; `approve` shows the selected route/lifetime. Grant lists
show actual scope/expiry. Revoking a route grant removes that permission only.
No `--allow-host-network` is added by default. When explicitly selected, report
that host-wide network effect rather than calling it agent-only network access.

Successful empty reads use `No services available.` / `No service access for demo.`
and `No pending service requests.` respectively. Failed catalogue reads say
`Service catalogue unavailable: proxy unavailable.` They never imply zero services.
Offline `generate`/`check` and `assess-host` use the package and assessment
interactions in section 8. They activate nothing and grant no host access.

### TLS and mount protection

```text
$ safeyolo tls ca
Instance CA: SHA-256 {{DIGEST}}
$ safeyolo tls upstream
Additional upstream CA: none (saved configuration)
$ safeyolo tls upstream ./company-ca.pem
Additional upstream CA saved: ~/projects/demo/company-ca.pem.
Restart the proxy to activate it. Packaged public roots remain trusted.
$ safeyolo tls passthrough add login.example.test:443
TLS passthrough saved: login.example.test:443, for the next proxy start.
HTTP content and credential/route checks are unavailable on that passthrough.
Network controls remain. Existing connections are unchanged.
$ safeyolo tls passthrough list
DESTINATION             APPLIES
login.example.test:443   Next proxy start
$ safeyolo mount protect ~/private
Protected ~/private and descendants against writable extra mounts.
Existing mounts and project workspaces are unchanged.
$ safeyolo mount list
PROTECTED PATH
~/private
$ safeyolo mount unprotect ~/private
Removed extra-mount protection for ~/private.
$
```

`tls ca --pem` outputs only the public certificate, not the signing key.
`tls upstream --clear` restores packaged-root selection for the next start.
Passthrough remove names the destination and pending activation. Invalid PEM or
host syntax leaves the saved selection unchanged and names the actual invalid
input. Empty passthrough/protection lists say `No saved TLS passthrough
destinations.` / `No protected extra-mount paths.` No read starts a proxy.
Protection does not retroactively revoke a live mount or block an explicit
read-only mount. No mount restriction is invented by this proposal.

### Guided connections, support and delegated approvals

Ordinary guided edits keep prepared documents, acknowledgements and exact
revisions within the existing owners. This is a representative existing local
support setup with two saved agents, not a grant selected by their names alone:

```text
$ safeyolo configure support troubleshoot
Support: troubleshoot
  1  lens
  2  demo
Supporter [1/2/q]: 1
Target [1/2/q]: 2
Authority lifetime [standing]: 1h
Support authority
  Supporter: lens -> demo
  Scope: selected diagnostic inspection only
  Guest administration: not included
  Host commands and sockets: not included
  Expiry: {{UTC}}
  a  Apply
  d  Details
  q  Cancel
Choice [q]: a
Support troubleshoot active.
$ safeyolo support grants
NAME          SUPPORTER  TARGET  SCOPE                  EXPIRES
troubleshoot  lens       demo    Diagnostic inspection  {{UTC}}
$ safeyolo configure revoke-support troubleshoot
Support troubleshoot revoked. Completed operations are retained.
$
```

The real guide presents only scopes its current schema offers; inspection,
guest administration and saved-worker control are separate choices. If guest
administration is selected, the pre-decision view explicitly includes target
credentials, mounts and delegations; it grants no host socket or arbitrary host
execution. No instance/room membership is substituted for a grant. A stale
prepared proposal is re-rendered before `a` can apply it. Blank/EOF/`q` leaves
the pending edit unapplied, retaining earlier completed steps and a same-command
resume instruction. No effect is retried merely because the display timed out.

#### Delegate approval decisions

The owner has local agents `lens` and `demo`, no existing `docs-review`
delegation, and no other deciding authority for this example. This flow grants
bounded decision authority. Sharing a diagnostic read alone cannot do that.

```text
$ safeyolo configure approvals docs-review
Approval delegation: docs-review - this instance
Current: none
Reviewers' instance
  1  This instance
  f  Select a trusted public identity file or instance directory
  q  Cancel
Instance [1]:
  1  lens
  2  demo
Reviewers (each can decide alone) [numbers, or q]: 1
Beneficiaries on this instance [numbers, or q]: 2
Approval scope
  n  Network destination
  c  Credential from a pending request
  s  Service authorization
  g  Gateway route
  r  Other supported pending request
  q  Cancel
Scope [n]:
Destination host or supported pattern: notes.example.test
Destination ports [443]:
Network actions [request,connect]:
Add another scope? [y/N]:
Delegation lifetime [standing]: 1h
Issued-permission lifetime [run]:
Approval delegation: docs-review
  Before: none
  Reviewer: lens on this instance; can decide alone
  Beneficiary: demo on this instance
  Scope: HTTP requests and TCP connections to notes.example.test:443
  HTTP paths and methods: all
  Deciding authority expires: {{UTC}}
  Issued network permission: demo's current verified run
  Other authority in this review: none found
  a  Apply and acknowledge these authority findings
  d  Details
  q  Cancel
Choice [q]: a
Approval delegation docs-review active.
$ safeyolo approvals delegations
NAME         REVIEWER  BENEFICIARY  SCOPE                         EXPIRES
docs-review  lens      demo         notes.example.test:443        {{UTC}}
$
```

The existing preview/acknowledgment, expected revision, authority-composition
and apply owners bind this decision. The overview's agent numbers remain tied
to the displayed durable identities. A change to a binding or definition
requires another review before apply. Deciding-authority expiry, each issued
permission's lifetime and a pending request's expiry are distinct. A standing
lifetime uses the literal review row `Deciding authority: standing until changed
or revoked`; the run/seconds prompt accepts `run` or positive seconds. Explicit
seconds render `Issued permission: at most 3600 seconds from each decision`
for input `3600`, with the permission's own finite restrictions retained.

For remote reviewers, `f` asks `Trusted public identity file or instance
directory:`. In this example the operator enters
`/home/sam/identities/review-host.json`, received through an authenticated
administrative channel. It contains reviewer `lens` from `review-host`.
The selection displays `Reviewer: lens on review-host` and asks
`Local display name [lens]:`. Its decision view uses that same owner and says
`Route available; current remote deciding access still requires this delegation`.
If the route cannot be inspected, show `Remote access: unverified` with its
actual authority finding; never turn that into proof of working decisions.
The public file is not a signing credential or proof of its sender.

The remaining supported scope choices have these exact prompts. Each returns
to `Add another scope? [y/N]:`, then the lifetime and complete review above.
Example values are fixed to this instance's installed `notes` service, `demo`
beneficiary and current pending records:

| Choice | Prompt sequence and example input | Literal scope rows in the review |
|---|---|---|
| `c` | Display `1  demo -> notes.example.test:443; credential permission pending`; ask `Request number [1/q]: 1` | `Scope: the displayed request's exact credential fingerprints to notes.example.test; all ports, methods and paths` and `Selecting this scope leaves the request pending.` |
| `s` | `Service: notes`; `Capability: read-notes`; `Account: default`; `Credential name: notes-key`; `Resource paths, comma-separated: /notes/team` | `Scope: notes / read-notes; account default; credential notes-key; resources /notes/team` |
| `g` | `Service: notes`; `Capability: edit-notes`; `Binding ID [none]:`; `HTTP method [GET]: DELETE`; `Request path [/]: /notes/team`; `Gateway decisions [once]:` | `Scope: DELETE /notes/team through notes / edit-notes; no contract binding` and `Gateway risk decisions: one use` |
| `r` | Display `1  demo -> room team; receive requested`; ask `Request number [1/q]: 1` | `Scope: demo's displayed room team identity and receive permission only` and `Selecting this scope leaves the request pending.` |

A pending-record selection rereads the canonical request before adopting its
scope. For absent or changed records, the complete result is respectively
`No matching pending beneficiary requests. No delegation applied; return when
the intended request is pending.` or `Request changed. No delegation applied;
rerun safeyolo configure approvals docs-review to select its current scope.`
An unsupported request says `This request has no supported delegation scope.
No delegation applied; use safeyolo approvals to inspect it.` No generic scope
or broad credential permission is substituted.

The details action displays the complete selected before/after record, exact
scope, reviewers' owning instances, beneficiary identities, revision and
current authority findings. It then repeats `Choice [q]:` for the same preview.
For an existing delegation, display its current rows first and ask `Keep these
scopes? [Y/n]:`; `n` goes to the scope menu. The final review shows both before
and after. No unchanged choice widens a scope.

Cancellation before apply prints `No delegation change applied. Saved authority
kept. Resume: safeyolo configure approvals docs-review`. For a stale apply:

```text
Choice [q]: a
Delegation changed during review. No change applied.
Current docs-review: lens -> demo; HTTP requests to notes.example.test:443.
Prepare a new preview for the same requested identities and powers? [y/N]: y
Approval delegation: docs-review
  Before: lens -> demo; HTTP requests to notes.example.test:443
  After: lens -> demo; HTTP requests and TCP connections to notes.example.test:443
  HTTP paths and methods: all
  Deciding authority expires: {{UTC}}
  Issued network permission: demo's current verified run
  Other authority in this review: none found
  a  Apply and acknowledge these authority findings
  d  Details
  q  Cancel
Choice [q]:
```

In this scenario another edit created an HTTP-only delegation while the first
preview was open. The new review retains the requested identities and powers;
`a` from the old review is not carried forward. After a lost apply reply:

```text
Apply outcome unknown. The decision was not repeated.
Inspect current authority: safeyolo approvals delegations
```

The existing canonical named record, revision and audit settle whether the
apply completed before another edit. This also supplies the shared stale,
cancel and uncertain-result treatment for support configuration.
Revocation is a distinct, concrete decision:

```text
$ safeyolo configure revoke-approvals docs-review
Revoke approval delegation docs-review?
  Reviewer: lens -> beneficiary demo
  Scope: notes.example.test:443; HTTP requests and TCP connections
  Removes future decisions through this delegation.
  Previously issued permissions and completed effects remain.
  Independent operator permissions, other delegations and service grants remain.
Revoke? [y/N]: y
Approval delegation docs-review revoked.
$
```

Blank/`n`/`q` prints `Delegation docs-review kept.` An absent record prints
`Approval delegation docs-review is not configured.` A concurrent change is
reread and reviewed before any new revoke. No audit-delivery failure is reported
as a failed revocation when the canonical change succeeded; instead print
`Delegation docs-review revoked; audit delivery pending.`
The explicit proposal-file `approvals delegation check|preview|apply|revoke`
and support `preview|apply|revoke|report` interfaces keep their existing owners.

#### Prepare a directional connection

This example uses independently initialized instances: `workstation` is the
source, `buildbox` is the destination. On buildbox, the ordinary `sam` account
owns `~/.safeyolo`, whose existing broker and monitor ports are 4222/8222.
The example host owns address 192.0.2.20 and the name
`coord.buildbox.example.test`. The source's public identity file was received
through an authenticated administrative channel. The connection handoff must
use that same trusted channel; filenames do not authenticate identities.
No participant obtains room, support or approval access merely by connecting.

The common entry screen and successful local-read branch are:

```text
$ safeyolo configure connection
Connection - this instance
  broker    Prepare the destination listener and trusted handoff
  import    Adopt a handoff addressed to this source
  activate  Restart this owner's proxy and Coord
  verify    Inspect a local endpoint or saved route
  q         Quit
Connection action [verify]:
Route [local]:
Local broker: authenticated and connected.
Operation authority and peer readiness are separate checks.
$
```

For an unavailable broker read the result is `Local broker unavailable. Saved
connection retained.` followed by `Inspect: safeyolo coord status`, exit 1.
A named saved route uses its selected endpoint and owner instead of `local`.
It never changes either end of the connection while inspecting it.

On buildbox, the fresh TLS broker branch starts from that same entry menu;
selecting `broker` produces:

```text
Connection action [verify]: broker
Destination: buildbox - ~/.safeyolo
Source instance
  f  Select a trusted public identity file or instance directory
  q  Cancel
Source [f/q]: f
Source identity: /home/sam/identities/workstation.json
Source: workstation; public identity from the selected file
Use this trusted source identity? [y/N]: y
Endpoint protection
  t  TLS - dedicated broker certificate and trusted CA
  n  Tailscale - this host's existing enrolled node
  l  Loopback - same-host sources only
  q  Cancel
Protection [t]:
Broker listen IP [127.0.0.1]: 192.0.2.20
Broker certificate names/IPs: coord.buildbox.example.test,192.0.2.20
Local broker TLS name [coord.buildbox.example.test]:
TLS material [generate/renew/import/reuse; default generate]:
Dedicated CA lifetime in days [3650]:
Broker certificate lifetime in days [365]:
Broker client port [4222]:
Source-visible broker URL [tls://192.0.2.20:4222]: tls://coord.buildbox.example.test:4222
Connection review
  Direction: workstation -> buildbox; no reverse route
  Listener before: loopback default
  Listener after: 192.0.2.20:4222 (TLS)
  Source endpoint: tls://coord.buildbox.example.test:4222
  Protection: certificate names, key, expiry and dedicated CA validated
  CA fingerprint: {{DIGEST}}
  CA trust changed: no prior selected CA
  Peer credential: scoped to workstation; no automatic expiry
  Permissions added: broker authentication only; no room, support or approval grant
  Private keys: retained on buildbox; not included in the handoff
  Activation: restart buildbox's proxy and Coord; requests/feeds may be interrupted
  a  Save configuration and trust
  d  Exact values and certificate details
  q  Cancel
Choice [q]: a
Broker configuration and source trust saved. Activation still required.
Private handoff directory: /home/sam/handoffs/workstation-buildbox
Private handoff saved: ~/handoffs/workstation-buildbox
Contains the scoped broker credential and public CA; keep it private.
On workstation: safeyolo configure connection, then import.
On buildbox: safeyolo configure connection, then activate with ports 4222/8222.
$
```

The source selection first lists any known existing instances with their owning
root/identity source; selecting one uses the same identity review as `f`.
If it resolves to buildbox itself, refuse with `Select a different initialized
source instance. No broker configuration or trust applied.`
`d` displays the exact selected durable identities and roots, certificate
names/paths/validity, listener, source URL and trust/credential changes, then
returns to the same `Choice [q]:`. It never displays a private key or token.
Blank/`q` before apply prints `No broker configuration or trust applied.
Generated material kept on buildbox. Resume: safeyolo configure connection`.
Preparation may create private TLS material and a scoped peer credential before
this decision. Cancellation does not claim to erase those files. Their retained
paths appear in deliberate details and interruption recovery for reuse.

The other protection choices use the identical connection review, with these
exact prompt and row substitutions; no free-form description is deferred:

| Choice | Prompts and fixed scenario inputs | Replacement review rows |
|---|---|---|
| `n` | Display `Tailscale node: buildbox (100.64.0.20)` from current status; `Broker listen IP [100.64.0.20]:`; `Broker client port [4222]:`; `Source-visible broker URL [nats://100.64.0.20:4222]:` | `Listener after: 100.64.0.20:4222 (Tailscale)`; `Source endpoint: nats://100.64.0.20:4222`; `Protection: current assigned address and stable Tailscale node verified; tailnet policy unchanged`; omit CA rows |
| `l` | `Broker listen IP [127.0.0.1]:`; `Broker client port [4222]:`; `Source-visible broker URL [nats://127.0.0.1:4222]:` | `Listener after: 127.0.0.1:4222 (loopback)`; `Source endpoint: nats://127.0.0.1:4222`; `Protection: same-host loopback only; unsuitable for a remote workstation`; omit CA rows |

The loopback example requires a separately initialized source on the same host.
The review discloses that limit; a loopback URL on a remote workstation reaches
that workstation, not buildbox. Endpoint validation checks a literal loopback
address, not the physical location of an identity file's owner.
Unavailable Tailscale status prints `Tailscale identity unavailable. No broker
configuration or trust applied. Inspect the host's Tailscale connection, then
resume: safeyolo configure connection`. It does not choose TLS or enrol a node.

On an existing TLS configuration, the material prompt defaults to `reuse`.
`generate` uses the two lifetime prompts above; `renew` asks `Current dedicated
CA private key PEM:` and `Broker certificate lifetime in days [365]:` while
retaining its CA; `import` asks `Broker certificate chain PEM:`, `Broker private
key PEM:` and `Trusted broker CA PEM:`. `reuse` asks for no new key material.
All four validate expiry, names, key matching and separation from the
interception CA. A bad input reports `Broker TLS validation failed: certificate
name does not match coord.buildbox.example.test. No broker configuration or
trust applied. Correct the selected certificate, then resume: safeyolo configure
connection` for that scenario, exit 1.

An existing source credential is reused unless the operator answers `y` to
`Rotate workstation's broker credential? Existing support/approval grants will
need an explicit new grant. [y/N]:`. With rotation, the review replaces its
credential row by `Peer credential: rotated; old grants remain invalid until
explicitly granted again`. A changed CA shows `CA trust changed: yes; other
source routes need this CA before reconnecting`. The existing validation,
trust-rotation acknowledgment and apply owners enforce those changes.

An existing handoff output directory is refused without overwriting it:
`Handoff directory already exists: ~/handoffs/workstation-buildbox. Broker
configuration and trust are saved; choose a new handoff directory on resume.`
If trust saving fails after configuration saving, print `Broker configuration
saved; source trust failed. No source handoff completed. Inspect saved steps:
safeyolo configure connection, then verify`. If export fails after trust was
saved, print `Broker configuration and source trust saved; handoff export failed.
Source route remains pending. Resume: safeyolo configure connection`.
Neither result restarts services or declares a cross-host connection active.

#### Import and activate the connection

On workstation, the operator has privately transferred the complete handoff to
`~/handoffs/workstation-buildbox`. Selecting `import` from the entry menu gives:

```text
Connection action [verify]: import
Private handoff directory: /home/sam/handoffs/workstation-buildbox
Handoff addressed to: workstation - this instance
Destination: buildbox
Use only a handoff received through your trusted administrative channel.
Saved home route name [primary]: buildbox
Connection review
  Source: workstation - ~/.safeyolo
  Route buildbox before: none
  Destination: buildbox - ~/.safeyolo on buildbox
  Endpoint: tls://coord.buildbox.example.test:4222
  Protection: dedicated broker CA, fingerprint {{DIGEST}}
  CA trust rotation: no prior selected CA
  Credential: scoped broker credential, retained privately on workstation
  Activation: next request; no local listener or reverse route added
  Permissions added: no room, support or approval grant
  Route removal, trust revocation and grant revocation are separate operations.
  a  Install this destination and trust
  d  Exact values and certificate details
  q  Cancel
Choice [q]: a
Route buildbox saved; ready for the next request.
Broker authentication: unavailable (destination activation pending).
On buildbox: safeyolo configure connection, then activate.
$
```

`d` displays the same retained exact source/destination identities, roots,
endpoint, public CA and credential file path as the broker review, without
secrets. Blank/`q` prints `Route buildbox not changed. Private handoff kept.
Resume: safeyolo configure connection`. The addressed durable instance is
validated before any route install. A wrong-address file reports `Handoff is
not addressed to this instance. No route installed. Obtain this source's handoff
through the trusted administrative channel.` A malformed/unreadable file says
`Could not read the connection handoff. No route installed; check
~/handoffs/workstation-buildbox/connection.json and its private credential file.`
Neither error guesses a replacement destination or copies another owner's keys.

For an existing route, the same review shows its concrete prior owner/endpoint.
A CA change adds the broker branch's CA-rotation warning before apply. The
imported protection rows are exactly those selected in the broker table.
A lost route-install reply prints `Route installation outcome unknown. Private
handoff kept. Inspect route buildbox: safeyolo configure connection, then verify`.
The original saved route/acknowledgment is inspected before another apply;
absence of a reply is not permission to create another route.

On buildbox, `activate` then uses the saved destination settings:

```text
Connection action [verify]: activate
Broker client port [4222]:
Loopback monitor port [8222]:
Activate buildbox's saved connection?
  Stop and restart only buildbox's owned proxy and Coord.
  Client port: 4222; loopback monitor: 8222.
  Running guests remain; requests and feeds may be interrupted.
  Saved steps remain if a later activation step fails.
Restart this owner's services? [y/N]: y
Buildbox proxy and Coord active with the saved connection.
Broker authentication: verified.
Operation authority and peer readiness are separate checks.
$
```

Blank/`n`/`q` prints `Activation cancelled. Saved connection kept; running services
unchanged.` Zero/equal ports print `Client and monitor ports must be distinct
and nonzero. No services stopped.` If proxy stop fails, print `Activation stopped:
proxy stop failed; Coord was not changed. Inspect: safeyolo status`. If Coord
starts but proxy startup fails, print `Coord active on 4222/8222; proxy startup
failed. Inspect: safeyolo status`. If the final read is unavailable, print
`Activation state unknown. Saved connection kept. Inspect: safeyolo coord status`;
never claim active from saved settings or a lost restart reply.

On workstation, the post-activation read uses `verify`, then route `buildbox`:

```text
Connection action [verify]: verify
Route [local]: buildbox
Route buildbox: configured; effective on the next request
Endpoint protection: verified TLS
Broker authentication: verified
Destination identity and request/reply: verified buildbox
Notification delivery: unverified
Operation authority and peer readiness are separate checks.
$
```

Successful transport/request-reply checks do not prove retained event delivery,
operation permission or model progress. Each unavailable observation remains
explicitly `unavailable`; an untested property remains `unverified`.

`configure identity FILE` reports a public identity export. `configure
command-centre` opens the selected owner's current connection view;
`configure command-centre FILE` warns before exporting its private full operator
credential to the explicit host file. That handoff uses an existing authenticated
administrative route, not a guest transcript. No listener or agent authority is
changed by export. The successful result names the private output path, with no
credential printed.

## 10. Diagnose what happened and inspect retained evidence

### Doctor: useful ordered checks

This example has a healthy Linux proxy and agent, available local-key storage,
healthy Coord and flow store, and no pending approvals. Each result comes from
the existing check owner; no process-existence shortcut replaces the request
pipeline probe.

```text
$ safeyolo doctor
Instance: ~/.safeyolo
PASS  Configuration                   Loaded
PASS  Saved policy                    Valid
PASS  TLS certificate                 Certificate and key can be loaded
PASS  Upstream CA trust                Packaged public roots
PASS  Local API tokens                Private files readable; values withheld
PASS  Linux runtime and namespaces    Selected bundled runtime ready
PASS  Guest inputs                    Selected inputs and ownership validated
PASS  Local logs                      Available
PASS  Retained flow store             Available
PASS  Proxy process                   Current owned process
PASS  Admin API and runtime identity  Authenticated current runtime
PASS  Request pipeline and egress controls  Controlled probe passed
PASS  Coord message plane             Connected
PASS  Credential store                Available
PASS  Pending approvals               None
PASS  Live traffic view               Available
PASS  Agent runtimes                  Current observations available

17 passed, 0 warnings, 0 failed, 0 skipped, 0 unknown. Overall: pass.
$
```

This is the selected scenario's inventory. Counts are calculated from the
actual checks, not hardcoded to 17. macOS replaces Linux runtime checks with
its actual guest/virtualization-helper checks. Optional configuration changes
the relevant rows. A failed prerequisite appears before its dependent skips;
only the prerequisite carries repair guidance. For a missing configuration:

```text
$ safeyolo doctor
Instance: ~/missing
FAIL  Configuration  No configuration at ~/missing/config.toml
      Select an installed instance, or install into ~/missing first.
SKIP  Saved policy   Configuration prerequisite failed
SKIP  TLS certificate  Configuration prerequisite failed
SKIP  Upstream CA trust  Configuration prerequisite failed
SKIP  Local API tokens  Configuration prerequisite failed
SKIP  Guest inputs  Configuration prerequisite failed
SKIP  Sandbox runtime  Configuration prerequisite failed
SKIP  Local logs  Configuration prerequisite failed
SKIP  Retained flow store  Configuration prerequisite failed
SKIP  Proxy process  No verified running proxy
SKIP  Admin API and runtime identity  Requires a verified running proxy
SKIP  Request pipeline and egress controls  Requires the authenticated Admin API
SKIP  Coord message plane  Requires the authenticated Admin API
SKIP  Credential store  Requires the authenticated Admin API
SKIP  Pending approvals  Requires the authenticated Admin API
SKIP  Live traffic view  Requires the authenticated Admin API
SKIP  Agent runtimes  Configuration prerequisite failed

0 passed, 0 warnings, 1 failed, 16 skipped, 0 unknown. Overall: fail.
$
```

The current check owner supplies these dependency skips. The missing instance
is not started or populated. A malformed existing configuration instead says
restore or repair that selected file; it must not recommend initialization over
existing state.

Warnings and unknown checks are explicit, with useful action immediately below:

```text
WARN  Credential store  Passphrase vault locked
      Unlock when stored credentials are needed: safeyolo credentials unlock
UNKNOWN  Admin API and runtime identity  Current read unavailable
         Retry this instance's doctor after the proxy observation is available.
SKIP  Request pipeline and egress controls  Requires authenticated current runtime
```

No startup/repair is performed by doctor. Pass/warnings return 0; a failed or
unknown required check returns 1. Skips never count as passes. Selected JSON
contains the equivalent check, message, guidance, details, counts and aggregate
verdict. The operator does not need JSON to see the useful findings.

### Distinct diagnostics and interactive inspection

```text
$ safeyolo diagnose --agent demo
demo - policy and audit availability
Saved policy: readable
Active policy: current proxy revision
Audit: local file available
No test traffic was sent.
$ safeyolo inspect --agent demo
demo
  Sandbox: running
  Coding agent: running
  Requests needing review: 1
  a  Review requests
  d  Agent diagnostics
  l  Recent events
  t  Retained traffic
  q  Quit
Choice [q]: a
[enter the same section 6 approval review for demo]
```

`inspect` remains deliberate exploration and host control. Its menus use the
selected actual agent/factory context and current offered actions; `r` for retry
is shown only for a proved stopped/failed harness and never for unknown runtime.
It does not replace the ordinary short `watch` recommendation. Unavailable
evidence or model assistance leaves local logs, direct policy controls and
diagnose usable. Model interpretation is labelled as such and cannot mutate
access. EOF/`q` exits without stopping the agent. Empty contexts offer agent
selection from the saved list; failed inventory reports its read failure.

### Logs, traffic, resources and observations

```text
$ safeyolo logs -a demo -n 3
10:00:01  demo  request blocked  mcp-proxy.anthropic.com  approval required
10:01:14  demo  credential permission applied  current run
10:01:19  demo  request allowed  mcp-proxy.anthropic.com
$ safeyolo logs -a review -e credential
No matching retained events for review.
$ safeyolo traffic list --agent demo
FLOW  METHOD  HOST                     STATUS  BODY
1     GET     mcp-proxy.anthropic.com    200     not retained
$ safeyolo traffic body 1 response --agent demo
Response body was not retained. Reading traffic does not enable capture.
$ safeyolo resources
Current host measurements
  Memory: 8 GiB used / 16 GiB
  CPU: 20% observed
  Storage: 30 GiB available
  Queued work: 0 observed
$ safeyolo observations
Current runtime observations
  Requests: 42
  Connections: 8
  Retained loss: 0 observed
$
```

These are controlled scenario values, not live factory telemetry. `resources`
names observation age/source and missing samples when relevant. `stream NAME`,
`--offset` and `--deep` retain their actual measurements and read limits, not
invented forecasts. `observations --details` exposes actual counters/histograms;
restart changes its runtime and reload retains counters. Neither command
enables payload capture. A failed read prints its actual unavailable metric,
never zero.

Log listing/pivots retain evidence provenance and uncertainty: `logs list`
lists retained namespaces, `logs request ID` and `logs connection ID` show the
selected instance/runtime joins. Recorded facts are not current inventory or
proof of complete coverage. Missing/conflicting evidence stays explicit. A
concrete pivot failure is `Cannot join this request: instance/runtime selection
is ambiguous. Use logs list to select the retained namespace.` `--file` reads
explicit offline evidence without a running instance; `--raw` and `--json`
remain explicit machine modes. Event/severity/tail filters are discoverable in
leaf help. Live activity uses `agent watch demo` or watch's log-only mode rather
than inventing an unsupported `logs --follow` flag.

Traffic `show`, body, websocket, message and export retain their respective
current evidence owners. Human show reports selected request/response metadata,
whether a body is retained and its actual availability. Body output is an
explicit content request; an unavailable/truncated body is labelled as such.
WebSocket view reports retained messages and loss, not handshake-only
authorization. Export reports the selected existing format/path and omissions;
it does not enable capture. Invalid IDs identify the missing flow, not an empty
store. Read failures name unavailable evidence without discarding other reads.
Structured modes preserve complete existing evidence, including provenance and
truncation, rather than wrapping a shortened human report in JSON.

## 11. Maintain the instance and use deliberate advanced tools

### Proxy lifecycle and upgrades

```text
$ safeyolo start
Proxy ready.
$ safeyolo start
Proxy already ready.
$ safeyolo stop
Proxy stopped. Agent sandboxes remain running.
$ safeyolo stop --all
Proxy and saved agent sandboxes stopped.
$ safeyolo upgrade status
Selected host: {{RELEASE}}
Running proxy: selected host
Running agents: 1 on the selected guest
$ safeyolo upgrade
Published production releases
  1  {{RELEASE}}  Compatible with this host
  q  Cancel
Release [1/q]: 1
Upgrade impact
  Host: selected published release, verified
  Guest: compatible retained selection
  Proxy: restart required
  demo: restart required to adopt the selected guest
  State: configuration, credentials, homes and Coord retained
  a  Activate and restart proxy; select agent restarts
  s  Select components; leave running processes unchanged
  d  Details
  q  Cancel
Choice [q]: s
Components selected. Running proxy and agents are unchanged.
Inspect activation state: safeyolo upgrade status
$
```

Release discovery is read-only. Acquisition/verification may show one meaningful
wait line; no repeated phase chatter. `d` lists exact host/guest identities,
retained stores, incompatibilities and affected processes before selection.
Activation shows named agents with `Restart agents [none]:` and accepts only
listed names; blank chooses none. `a` is already the explicit activation
decision, not followed by another generic yes prompt. Component/store
compatibility refusal happens before selection/stop. A partial activation
reports the actual stopped, selected and running components and retains the
same-instance recovery; it does not repeat the upgrade effect after a lost reply.

```text
$ safeyolo upgrade --release '{{RELEASE}}' --preview
Verified upgrade prepared. Selection and running processes are unchanged.
$ safeyolo guest upgrade
Guest selected for the next sandbox boot. Running agents are unchanged.
$ safeyolo upgrade rollback
Rollback refused: the previous host cannot read current Coord state.
Selection and retained state are unchanged.
Keep the selected compatible host; inspect: safeyolo upgrade status
$
```

Explicit `--activate` retains the existing no-prompt operation with complete
inputs. `--bundle`, explicit guest digest, releases, status and rollback remain
available. Guest rollback reports the retained selected guest, without claiming
to reverse user/Coord state. OCI acquire/download/kernel-assets are deliberate
acquisition tools: show verified selected input/output identity and failures,
with no authentication/setup prompts in an explicit preparation-only route.
Running guest bytes change only at the existing sandbox restart boundary.
No automatic system-runsc fallback or removal of the explicit override is
proposed.

For a long guest acquisition, progress is meaningful rather than silent or
invented. This proposed fixture has a known 48 MiB archive size and measured
download bytes; the chosen guest tag is the operator's reported Kali selection,
not a claim that its boot passed:

```text
$ safeyolo guest upgrade --index sha256:0e8b83d2f81646f43ae401e4a1bb70b23055d396631661b4bc90bb3e02fb1ac7
Downloading guest: 12 MiB / 48 MiB
[update that same terminal line from measured byte counts]
Downloading guest: 48 MiB / 48 MiB
Verifying guest...
Preparing guest...
Guest guest-2026-10-31.274 selected for the next sandbox boot.
Running guests are unchanged.
$
```

The byte count uses the actual verified download metadata, not this fixture's
48 MiB size. When the total is unknown, show only measured bytes. Cached verified
inputs skip download progress. Verification/preparation show their named phase
once while it is active; no invented percentage or recurring timer line appears.
Interactive measurable updates reuse one line and leave their final state in
scrollback. Redirected/noninteractive use prints one download-start line and
one line per actual verification/preparation phase, without carriage-return
updates or prompts. Progress goes to stderr; a selected JSON result remains
complete machine-readable stdout. Human completion names the selected guest
and next-boot scope once.

Failure and interruption preserve their actual boundary:

```text
Guest verification failed: archive digest mismatch.
The installed guest selection is unchanged. The unverified archive was not selected.
$
```

An interrupted download removes its partial blob and retains completed verified
inputs. During extraction, cancellation waits for owned staging cleanup before
returning; unverified cleanup is reported explicitly. A retained prepared tree
is reusable only after its existing identity/ownership checks. This progress
change adds no guest boot or new package-qualification claim.

### Jobs and schedules

The operator supplied the trusted example job definition; no job content is
generated or run by this document.

```text
$ safeyolo job validate ./check.json
Job definition valid. No job ran.
$ safeyolo job run ./check.json --input ./sample
Job completed: exit 0.
Output: 3 records checked.
$ safeyolo job schedule daily status
daily: saved and adopted; next run {{UTC}}.
Last run: completed, exit 0; result delivered.
$ safeyolo job schedule daily pause
daily paused. Future runs disabled; an active job may finish.
$
```

Failure shows actual exit/signal/deadline and retained output limits. A `PASS`
word printed by guest code does not become an owner verdict. Helper/VM status
and an unknown outcome remain distinct. `--console-file` is an explicit private
output request, refuses an existing file, and does not replace the final result.
Schedule configure/resume reports saved versus broker-adopted state and its
actual next event. Unavailable broker adoption does not claim a running schedule.
No recurring host schedule or new broker is installed just to produce a preview.

### Coord and Factory

The example room and factory already belong to this operator. Canonical work,
authority and exact-output review retain their existing semantics.

```text
$ safeyolo coord room list
ROOM     MEMBERS
project  2
$ safeyolo coord room create demo
Created room demo.
$ safeyolo coord room create demo
Room demo already exists. No change.
$ safeyolo coord grant demo coordinator
Granted coordinator access to demo (receive, send, page_operator).
$ safeyolo coord grant demo coordinator
coordinator already has this access to demo. No change.
$ safeyolo coord revoke demo coordinator
Revoked coordinator's access to demo.
$ safeyolo coord status project
project - current room observations
Members: 2
Active work: 1 claimed; 1 open
Pending signals: 0
$ safeyolo factory doctor project
project: approved snapshot; roles and rooms ready.
$ safeyolo factory stop project
project stopped. Identities, checkpoints and messages retained.
$ safeyolo factory run project
project roles running from their retained checkpoints.
$
```

No retained message or process exit silently marks work complete. Native
check/output/acceptance actions keep their canonical named mutations. Room
membership does not imply administration or task assignment. Status/state bound
their default display and expose omitted counts; full exact records are requested
with the existing structured/read interfaces, not an automatic room dump.

For the original custom-port observation, a one-process explicit port choice
is not presented as a saved startup default. The current supported explicit
sequence is `safeyolo coord start --client-port 4422 --monitor-port 8422`, then
`safeyolo start`. After stopping Coord, those explicit ports must be selected
again unless the existing configured broker owner supplies them. The result
states that limitation and carries the selected ports in its next-start command;
this proposal does not invent a persistent port setting. Resource detail likewise
separates a configured Linux CPU scope (including the existing 400% systemd
selection where applicable) from observed effective enforcement. Missing effective
limit evidence says unknown; no new CPU configuration flag is advertised.
Command Centre application build stamping is a separate graphical-app finding;
this terminal proposal neither qualifies that app nor mistakes CLI version for
its build identity.

`coord` overview groups lifecycle/room/membership, send/chat/history,
work/signal/brief/state/inventory and federation/adapter/authoring commands as
the current help does. Ordinary send reports a message published, not delivered
to a human or accepted as work. Chat reuses the selected room; EOF exits it.
History labels canonical senders/sequences and bounded retention. Failed reads
do not report no messages. Grant/revoke report the exact room permissions and
durable agent, without implying target host authority.

Coord room/membership success ends at its explicit action sentence. It appends
no operation identifier or unsolicited JSON/help instruction. Complete receipts
remain in explicit JSON. Failure names the actual action/cause, for example
`Could not grant coordinator access to demo: agent identity unavailable. No
membership changed.` An uncertain creation says `Room-creation outcome unknown.
Inspect: safeyolo coord room list`; an uncertain grant says `Membership outcome
unknown. Inspect: safeyolo coord status demo`. The original operation is retained
for reconciliation. Neither a missing reply nor an already-exists result starts
another mutation automatically.

`factory setup FILE` previews the exact selected contract and affected roles,
then uses its existing snapshot approval, preparation, role-local authentication
and start owners. `approve` saves approval; `prepare` provisions without a model;
`run` reports actual role readiness. Valid staging/checkpoints are reused after
interruption. A genuinely fresh identity uses the existing explicit check; it
is never reset to bypass retained attention. Doctor identifies the failed role
or room and the actual next action. Send/history/release use their existing
approved recipients/targets. No parallel queue or message completion lifecycle
is introduced.

The setup decision itself is concrete. In this example `project.toml` describes
two existing role agents with valid workspaces and role-local authentication:

```text
$ safeyolo factory setup ./project.toml --preview
project - proposed setup
  Owner: demo (Codex)
  Reviewer: review (Codex)
  Room: project
  Existing identities and checkpoints will be reused.
No changes made.
$ safeyolo factory setup ./project.toml
project - proposed setup
  Owner: demo (Codex)
  Reviewer: review (Codex)
  Room: project
  Existing identities and checkpoints will be reused.
Approve this snapshot? [y/N/d: details]: d
[display this exact contract's role instructions, routes and authorities]
Approve this snapshot? [y/N/d: details]: y
project approved and prepared; roles running from retained checkpoints.
$
```

Changed contracts show the specific changed roles/routes and retained work
before approval. New identities, missing authentication or incomplete
preparation are reported at their actual boundary, for example
`project approved; reviewer login is missing. Continue: safeyolo factory login
project reviewer`. `factory login` hands over to that role's native client;
its exit does not claim model readiness. Rerunning setup recovers that same
approved snapshot rather than repeating approval or inventing fresh identities.
An invalid contract names its exact bad field and says `No snapshot approved.`
Noninteractive `--yes` selects only the existing snapshot approval; it does not
confirm fresh identities or supply missing authentication.

### Host signal evidence

This host evidence interface is separate from Coord attention signals. Its
configuration is already authored by the operator; receipt of evidence alone
does not confer effect authority. Bare discovery and explicit reference are:

```text
$ safeyolo signals
Signals - host evidence sources and adopted responses

  status                   Inspect retained evidence and response results
  configure FILE           Save selected sources and response rules
  assess RULE              Request an adopted guest-inventory assessment
  publish SOURCE KEY FILE  Publish a validated evidence update

Advanced
  keygen-update FILE       Create a private publisher signing key
  sign-update BUNDLE KEY OUTPUT  Sign an immutable native check/challenge bundle

More commands and options: safeyolo signals --help
$ safeyolo signals --help
Signals - host evidence sources and adopted responses
Usage: safeyolo signals COMMAND

  status [--json]
  configure FILE
  assess RULE [--json]
  publish SOURCE KEY FILE [--json]
  keygen-update PRIVATE_KEY.der
  sign-update BUNDLE.json PRIVATE_KEY.der SIGNED.json

The running proxy activates saved rules on its next control pass.
Without a proxy, no automatic response runs. assess does not start stopped agents.
publish uses the selected host-held broker credential and its publication ACLs.
A signed bundle is neither executed nor adopted by signing it.
Source credentials, endpoints and publisher private keys stay outside guests.

Example: safeyolo signals status
$
```

In the empty-instance scenario, `signals status` prints `No signal sources
configured.` In this separate configured scenario, the selected source is
`maintenance` and the adopted guest-inventory rule is `packages`:

```text
$ safeyolo signals configure ./signals.toml
Signal sources and rules saved; activation pending the proxy's next control pass.
$ safeyolo signals assess packages
Assessment requested for packages. Completion is not yet observed.
No stopped agent was started. Inspect: safeyolo signals status
$ safeyolo signals status
SOURCE       RECORDS  EVIDENCE
maintenance  1        Recorded at {{UTC}}; source health unavailable
packages: assessment requested; completion not observed
$ safeyolo signals publish maintenance packages ./evidence.json
Published maintenance / packages. Response completion is unverified.
$
```

A stopped proxy replaces the configure result by `Signal sources and rules saved;
proxy stopped, automatic responses inactive.` Status never refreshes guest state
just by reading it. Failed/unknown source health stays distinct from a successful
empty inventory. An invalid rule says `Cannot request packages: no adopted guest
inventory collection. No assessment requested.` A publication conflict says
`Update conflicts with the current source identity, revision or evidence time.
No update published.` The original source/key/revision is inspected before any
retry after an unknown publication outcome. Signing tools retain their requested
public-key/bundle output format; they do not print secret material.

### Labs, demonstrations and temporary instances

Bare `lab`, `demo` and `upgrade` keep their useful guided behavior. They do not
turn into group-manual dumps. Here the current project workspace and installed
Lab inputs are already known:

```text
$ safeyolo lab
What do you want to build, test, or understand? Test a policy change on sample traffic
Lab: safeyolo-lab
Workspace: ~/projects/demo (read/write)
Exiting keeps the Lab, workspace and evidence.
Teardown stops only this Lab's owned session and guest.
Create this Lab? [y/N]: y
[handoff to the same owned Lab controller; the controller proposes its experiment]
$ safeyolo lab --status
safeyolo-lab: controller running; workspace and evidence retained.
$ safeyolo lab
[return to the same Lab; no repeated objective or workspace question]
$ safeyolo lab --teardown
safeyolo-lab stopped. Workspace, authentication and evidence retained.
$
```

Missing assets fail before creation with `Lab inputs unavailable in this
installation. Select prepared --nested-assets PATH or restore the installed
Lab assets.` A dead owned controller offers the existing `--recover` operation;
`--relaunch` explicitly replaces that owned controller. Neither action adopts
another agent/session. A blank objective says `Enter a Lab objective, or q to
cancel.` A cancelled creation says `Lab creation cancelled. No agent was changed.`
Known valid objective, workspace and identity are reused on return. A selected
different objective requires another explicitly named Lab, not silent replacement.

For the existing owned Demo, this scenario has a supported host Codex login
and no conflicting disposable workspace:

```text
$ safeyolo demo
Demo
  1  Build and test a tiny web app using an owned JSON service
  q  Cancel
Task [1]:
The guest can read the login copy. The host file stays unchanged.
Copy the supported host Codex login into the disposable guest? [y/N]: y
Cleanup: stop this Demo and remove its fixture permission and disposable files.
[handoff to the Demo's native Codex task]
Demo app requests the owned JSON service.
  a  Approve this fixture request
  d  Reject
  e  Evidence
  q  Cancel
Choice [q]: a
[verify the existing fixture decision and retained real task result]
Demo result ready.
  e  Evidence
  p  Request desktop preview
  Enter  Finish and clean up
Choice:
$
```

Without a supported source, offer the existing native guest login, or quit,
before starting the model task. A model or fixture error is displayed as failure
with its retained result; no fabricated successful app is shown. Preview requests
the existing separate desktop authority and reports missing packages/route when
unavailable. It is not direct HTTP publication. `--keep` changes the cleanup
sentence to retain disposable files after stopping. Existing reused authentication
and prior workspace settings remain. Explicit complete flags preserve
noninteractive use.

```text
$ safeyolo demo --help
Run an owned tiny-web-app demonstration.
Usage: safeyolo demo [--task tiny-web-app] [--workspace PATH] [--agent NAME]
                    [--auth-file FILE] [--keep]
Creates its owned workspace and agent; requires selected coding-client authentication.
By default, clean up its owned runtime after the demonstration.
Use --keep to retain its workspace and result.
$ safeyolo instance run --ephemeral -- safeyolo status
Instance: temporary private instance
Proxy: not started
Agents: none configured
$
```

Temporary-instance cleanup success is quiet once the requested command's output
is visible. Unverified cleanup retains the root and prints the exact
`--instance-dir PATH instance cleanup` command, with the path filled in. It
does not erase source assets or an independent instance. `asset-digest` prints
only the requested identity. Lab's existing nested approval/handoff describes
targeted effects, duration and retained results; no actual lab or paid journey
is started here.

## 12. Exactness and the implementation boundary

This proposal is one document for one review. The examples describe selected
states; they do not claim installed behavior or independent human acceptance.
Source inspection, command inventory and Markdown checks are the validation for
this draft. They do not replace the eventual real terminal and first-run proof.

After Craig approves the complete interactions, the existing
`proxy/operator-cli.json`, `proxy/operator_cli_codegen.rs`, compiled
`proxy/src/cli_spec.rs`, current command owners and existing native/PTY tests
must be extended together. The five current example scenarios do not cover
these workflows. The later implementation must bind literal output, input,
transitions, errors and retained effects for the chosen scenarios. Only the
narrow substitutions above and values from explicit scenario records vary.
Existing JSON producers keep complete evidence; interactive and explicit routes
keep the same authority owners. There is no new framework, separate approval
store or blanket “update goldens” way to accept a deviation.

Lens must reject deviations from the approved interactions and check the whole
terminal sequence, including handoff/exit, cancellation, delayed decisions,
new arrivals, stale state and uncertain effects. The normal packaged
first-run/connector acceptance keeps its actual platform, client and credential
limits. This draft authorizes no model request, package/release, target enrolment,
grant renewal, held runtime work or human acceptance of an implemented CLI.

## 13. One coverage and feedback index

This index connects the ordinary command families, Python baseline and explicit
feedback to the proposed screens above and the existing owners to extend after
approval. It is not a second inventory or acceptance record.

Source abbreviations: **P** is Python `2d5b3a14ed141fd48c718501659ab4337543f83d`;
**A** is Python `ae0b65bbe5aade88d438e674f4b02e9436a695db`;
**D** is Python `53495b17bfdf863a978249ff3fa606ebbba2a581`.
Paths below are relative to the repository. **Spec** means the existing
[proxy/operator-cli.json](../proxy/operator-cli.json) /
[proxy/operator_cli_codegen.rs](../proxy/operator_cli_codegen.rs) /
[proxy/src/cli_spec.rs](../proxy/src/cli_spec.rs) chain. **Human** means
[proxy/tests/native_human_cli.rs](../proxy/tests/native_human_cli.rs); **Host** means
[proxy/tests/native_host_cli.rs](../proxy/tests/native_host_cli.rs); **PTY** means
[proxy/tests/support/operator_pty.rs](../proxy/tests/support/operator_pty.rs) and the existing
[proxy/tests/native_operator_cli/watch.rs](../proxy/tests/native_operator_cli/watch.rs). These are extension locations, not
tests written or run for this proposal.

| Ground truth / ordinary surface | Concrete proposed interaction | Existing source and contract owner |
|---|---|---|
| #1716 whole-CLI outcome and [whole-CLI direction](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7287782406); P/A `cli.py` registrations | Sections [1](#1-install-and-carry-the-selected-instance)–[11](#11-maintain-the-instance-and-use-deliberate-advanced-tools), including empty/error/script paths and the command-family rows here | Spec, `bin/safeyolo/help.rs`, Human/Host/PTY |
| No args, help, full/scoped help, invalid/missing operands, JSON; retired `--root` | Sections [1](#1-install-and-carry-the-selected-instance)–[2](#2-discover-actions-without-reading-a-manual), including [literal full/group/leaf help](#full-help-and-scoped-discovery); preserve `--instance-dir`, complete explicit JSON and the grouped agent overview | P `cli.py`; current `bin/safeyolo.rs`, help, `operator_output.rs`; Spec/Human |
| [01 installer brevity](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304025525), original consent and normal-Return defect | Section [1](#1-install-and-carry-the-selected-instance) exact host changes/details/default/invalid/cancel and rootless preparation | `scripts/install_native.sh`, `install.sh`, `proxy/src/linux_host/prepare.rs`, Human/Host |
| [02 short correct handoff](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304097000), reopened custom-instance selection | Section [1](#1-install-and-carry-the-selected-instance) default, environment-selected and conflicting executable/instance | Installer, `host_lifecycle::current_instance_command`, `bin/safeyolo.rs`; Human |
| [03 harness choice](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304135516) | Section [3](#3-launch-choose-a-harness-and-reach-the-client) new Claude/Codex choice, saved reuse; no unsupported guided Pi claim | P agent/lifecycle; `host_launch.rs`, `host_boot.rs`; Spec/Human/Host |
| [04 setup boundary](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304208578) | Section [3](#3-launch-choose-a-harness-and-reach-the-client) one host-setup/workspace/guest-YOLO consent | `host_launch.rs`, shipped host scripts; Human |
| [05 custody choices](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304254245), superseded default by [06 host preference](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304354269) | Sections [3](#3-launch-choose-a-harness-and-reach-the-client)–[4](#4-host-credentials-storage-and-supported-authentication) first-run saved host-source choice and readiness/recovery before authentication, explicit guest exposure, source/storage distinction and honest fresh-host-login limit | `host_client_auth.rs`, `coding_client.rs`, `subscription_login.rs`, credential commands; Human/coding-client tests |
| [07 compatible entries](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304387218) and [state clarification](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304452427) | Section [4](#4-host-credentials-storage-and-supported-authentication) absent/empty/locked/unavailable/populated screens and real import prerequisite | P `commands/vault.py`; credential storage/import owners; Human/credentials tests |
| [08 quiet helpers](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304430898) | Common terminal rule; sections 1/3/5/11 quiet handoffs and visible failure | `host_launch.rs`, `host_boot.rs`, installer, launchers; Human/Host/PTY |
| [09 interruption](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304480358) | Section [3](#3-launch-choose-a-harness-and-reach-the-client) incomplete-auth retained-state/resume transcript; section 4 partial import/authorization | `host_launch.rs`, `host_client_auth.rs`; Human |
| [10 credential discovery](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304562776) | Section [2](#2-discover-actions-without-reading-a-manual) bare credentials, [full and scoped help](#full-help-and-scoped-discovery), vault correction | P vault; native help/credential commands; Spec/Human |
| [11 storage choices](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304612802), [key detail](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304661819), [op quit](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304679219) | Section [4](#4-host-credentials-storage-and-supported-authentication) local/passphrase consequences, hidden input, 1Password absent/installed/unusable/usable and resume | `credentials.rs`, credential commands/external provider; Human/credentials tests |
| [12 empty/missing/scoped help](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304720201), [Python comparison](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304776720) | Sections [2](#2-discover-actions-without-reading-a-manual)/[4](#4-host-credentials-storage-and-supported-authentication) old-current comparison, direct add/import, prompted missing name | P vault; Spec/help/credential commands; Human |
| [13 credential purpose](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304802219) | Section [4](#4-host-credentials-storage-and-supported-authentication) explicit key/token/subscription kind before hidden value; name conveys no provider identity | `Credential`, import-client/import-codex, external references; Human/credentials tests |
| [14 short typing](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304841273) | [CLI-wide short forms](#short-forms-across-ordinary-journeys) and sections 3–11: saved context, existing config/diag/-d/-c/log aliases, omitted default TTL, prompted credential inputs and inline decisions; `--auth` only new option spelling; complete explicit forms retained | Spec, host launch/auth parsers and emitters; Human/Host |
| [15 quiet launch](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304912695), [global deletion-first rule](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304946560), [Unix-style rule](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304266542) | Common terminal rule and sections 1–11: no routine internals, inventory manuals or redundant success | Existing renderer/launch/helper owners; Spec/Human/Host/PTY |
| [Positive inference](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304965867) does not resolve [16 connector/handoff](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7304996263) | Section [6](#6-review-requests-directly-and-return-to-monitoring) connector classification/unknowns, known denial consequences on the primary screen, direct watch guidance and explicit reconnect after failed call | `credential_guard`, watch/approval resolver, maintained skill guidance; native operator tests/PTY |
| [17 single-request review](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7305055490), [keys](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7305084514), superseded success text by [quiet success](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7305094939), [Python sequence](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7305116403) | Section [6](#6-review-requests-directly-and-return-to-monitoring) old/proposed comparison and complete zero/one/multiple/arrival/stale/decision-to-idle sequences | P `commands/watch.py:1824`; native `operator_commands/watch.rs`, resolver and audit; Spec/PTY |
| [18 normal exit](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7305404944) | Section [5](#5-agent-identity-lists-control-and-recovery) normal zero exit → shell, explicit detach/reattach, visible failed exit | `host_launch.rs`, `host_lifecycle.rs`, guest launcher scripts; Host/PTY |
| [21 ordinary exit stops sandbox](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7306177159), superseding 18's earlier keep-running default | Section [5](#5-agent-identity-lists-control-and-recovery): verified A Python history, ordinary exit/cessation/restart, explicit keep-running, persistent ownership, detach/lost connection and refused/failed stop | A `agent_lifecycle.py:491`; P native delegation at `agent_lifecycle.py:279`; existing host lifecycle/launch owners; Spec/Host/PTY after approval |
| [22 long guest-upgrade progress](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7306236879) | Section [11](#11-maintain-the-instance-and-use-deliberate-advanced-tools): measured download, verification/preparation, redirected/JSON progress, failure/interruption and next-boot completion | Existing guest acquisition/download timing/archive/selection owners; Spec/Human/guest-upgrade tests after approval |
| [24 device-code routing timeout](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7306420832), [distinct unknown-secret approvals](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7306467930), [relaunch recovery](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7306490034) | Sections [3](#3-launch-choose-a-harness-and-reach-the-client)/[6](#6-review-requests-directly-and-return-to-monitoring): provider sign-in versus routing, usable persistent key, exact-fingerprint decisions, retained-login inspection and recovery without needless reauthentication; cause remains unconfirmed | Existing Codex login, routing, approval and lifecycle owners; Spec/Human/Host/PTY after approval |
| [25 Coord success clarity](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7306526697) | Section [11](#11-maintain-the-instance-and-use-deliberate-advanced-tools): created/granted/revoked versus already-exists/no-change/failure/uncertain; complete receipts stay explicit | Existing `coord_rooms`/membership/room-status renderers and native Coord contracts; Spec after approval |
| [23 empty Codex login](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7306353887) | Section [3](#3-launch-choose-a-harness-and-reach-the-client): neither login exists, Enter starts native guest sign-in; cancel/EOF retain state; explicit file-copy source stays in deliberate auth guidance | Existing `host_launch::select_codex_login` and guest-login copy/adoption owners; Spec/Human/Host/PTY after approval |
| [19 good agent overview](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7305429374), [20 list only](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7305493130) | Sections [2](#2-discover-actions-without-reading-a-manual)/[5](#5-agent-identity-lists-control-and-recovery) preserve overview; populated compact harness/state table ends immediately | P agent inventory; Spec and `host_commands.rs`; Human |
| Human names, collision/rename, hostname/tmux; reopened secure-home defect | Section [5](#5-agent-identity-lists-control-and-recovery) identity-preserving rename/refusal, names and terminal identity; section 3 first setup | P/D agent/lifecycle; `host_agents`, `host_launch`, OCI boot/home and tmux owners; Human/Host |
| Status versus diagnostics; original/reopened truthful lifecycle evidence | Section [5](#5-agent-identity-lists-control-and-recovery) short state / useful diagnostic observations and unknown recovery; section 10 distinct doctor/diagnose | D lifecycle; `host_commands`, `host_lifecycle`, `host_doctor`; Human/Host |
| Agent add/start/run/stop/status/list/config/diag/diagnostics/remove/attach/shell/watch/auth/launch/rename | Sections [2](#2-discover-actions-without-reading-a-manual)–[5](#5-agent-identity-lists-control-and-recovery); activity `agent watch` in section 10; preserved explicit aliases | P/D agent and current 33-entry Spec inventory; Human/Host/PTY |
| Agent create/configure/retire/lifecycle/cleanup/recover/present/publish/publications/unpublish/mount/unmount/mounts | Sections [5](#5-agent-identity-lists-control-and-recovery)/[7](#7-open-an-app-through-the-right-access-path); scheduled saved/adopted/current distinctions and read-only recovery | Host command, scheduled lifecycle, web-publication and desktop owners; Host/Human |
| Original direct HTTP sharing, own guest versus desktop versus gateway | Section [7](#7-open-an-app-through-the-right-access-path) localhost/SSH/tailnet, audience/port/expiry/scoped stop; [gateway definition/adoption/port authorization](#guest-browser-and-an-agent-consumer) with hosting identity demo and failure/recovery | A `agent.py`/preview; `proxy/src/desktop_present/web.rs`, `services.rs`, `services/catalog.rs`, `admin_api/services.rs`, `http.rs`, `provider_stream.rs`, `host_platform.rs`; existing web-publication/host/provider contract tests |
| Original [umask/related triage](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7165019470), [delayed Codex decision](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7166598490), [stop/relaunch output](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7166710769) | Sections [3](#3-launch-choose-a-harness-and-reach-the-client)/[5](#5-agent-identity-lists-control-and-recovery)/[6](#6-review-requests-directly-and-return-to-monitoring)/[11](#11-maintain-the-instance-and-use-deliberate-advanced-tools): secure fresh state/refusal, concise stop, retained-login reuse, delayed-decision recovery; custom-port/CPU limits stay truthful, GUI build stamping is separate | Existing host-state, login, approval, resource and Coord owners; Human/Host/PTY after approval |
| Original default provider access, Codex source choice and delayed-login recovery | Sections [3](#3-launch-choose-a-harness-and-reach-the-client)/[4](#4-host-credentials-storage-and-supported-authentication)/[6](#6-review-requests-directly-and-return-to-monitoring) explicit supported sources, current-state authorization, no generic replay, preserved personal-login deferral | `host_client_auth`, `coding_client`, subscription owners, Codex routing; existing coding-client/proxy contracts |
| Credential init/list/add/import-client/import-codex/reference/provider/approve/unlock/lock/remove/refresh-host-task | Sections [4](#4-host-credentials-storage-and-supported-authentication)/[6](#6-review-requests-directly-and-return-to-monitoring)/[8](#8-inspect-host-packages-and-retained-task-access)/[9](#9-inspect-and-change-access-without-losing-its-scope): each distinct storage, source, adoption, authorization and removal purpose | Credential commands, vault/external/subscription owners; Human/credentials/native operator contracts |
| Services list/show/authorize/authorized/revoke/bind/approvals/approve/grants/revoke-grant/generate/check/assess-host | Sections [6](#6-review-requests-directly-and-return-to-monitoring)/[7](#7-open-an-app-through-the-right-access-path)/[8](#8-inspect-host-packages-and-retained-task-access)/[9](#9-inspect-and-change-access-without-losing-its-scope): catalogue, selected access, binding and separate risk lifetimes | Service catalogue/gateway/effect owners; native operator/service contract tests |
| Policy show/check/evaluate/apply/capabilities/assess/restore/feeds; config check; TLS CA/upstream/passthrough; protected mounts | Section [9](#9-inspect-and-change-access-without-losing-its-scope); saved/effective state, restart and retained-age consequences | P policy/cert/proxy/mount; native policy/feeds/TLS/mount owners; Human/Host |
| Configure identity/command-centre/connection/support/approvals/revocations | Section [9](#9-inspect-and-change-access-without-losing-its-scope): literal [delegation](#delegate-approval-decisions), [broker](#prepare-a-directional-connection) and [import/activation](#import-and-activate-the-connection); exact effect/custody, private handoff, stale/cancel/partial activation | `operator_commands/configure.rs` and `operator_commands/configure/connection.rs`; native operator/diagnostic-disclosure tests |
| Support grants/verify/notices/result/receipts/receipt/recover/preview/apply/revoke/report; approval delegations/share/narrow-diagnostics; helper decisions | Sections [6](#6-review-requests-directly-and-return-to-monitoring)/[9](#9-inspect-and-change-access-without-losing-its-scope): scoped inspection versus administration/delegation, canonical original-result recovery and disclosure | Support/delegation/disclosure owners; native operator/diagnostic-disclosure tests |
| Logs/list/request/connection; resources/stream; traffic/list/show/body/websocket/message/export; observations/details; diagnose/inspect | Section [10](#10-diagnose-what-happened-and-inspect-retained-evidence) requested evidence, provenance, read failures, loss and complete structured modes | P logs/doctor; operator, NSM/flow/measurement owners; Human/native operator observation tests |
| Start/stop/status/doctor, guest acquisition/upgrade/rollback/kernel-assets, host upgrade | Sections [1](#1-install-and-carry-the-selected-instance)/[10](#10-diagnose-what-happened-and-inspect-retained-evidence)/[11](#11-maintain-the-instance-and-use-deliberate-advanced-tools): selected versus running state, honest diagnostics and partial upgrade recovery | P lifecycle/doctor; host/guest/component/upgrade owners; Human/Host/upgrade tests |
| Coord lifecycle/room/membership/send/chat/history/work/signal/brief/state/inventory/federation/adapters; Factory setup/check/approve/prepare/login/run/doctor/stop/send/history/release | Section [11](#11-maintain-the-instance-and-use-deliberate-advanced-tools) current bounded observations, canonical mutations and retained checkpoints | P Coord and current `coord_rooms`/supervisor/Factory owners; existing Coord/Factory tests |
| Host signals configure/status/assess/publish/keygen-update/sign-update | Section [11](#host-signal-evidence): discovery, explicit reference, saved/active response rules, retained freshness and publication versus effect | `signals.rs`, signal response/control-update owners and existing native signal tests |
| Job run/validate/schedule, lab/demo, instance run/cleanup/asset-digest | Section [11](#11-maintain-the-instance-and-use-deliberate-advanced-tools) selected effects, actual outcomes, retained unknown cleanup and explicit full help | Existing job/lab/demo/instance owners and native tests |
| Old bootstrap/init/build/check/mode/policies/proxy/cert/setup/tmux/command-centre | Sections [1](#1-install-and-carry-the-selected-instance)/[2](#2-discover-actions-without-reading-a-manual)/[5](#5-agent-identity-lists-control-and-recovery)/[9](#9-inspect-and-change-access-without-losing-its-scope)/[11](#11-maintain-the-instance-and-use-deliberate-advanced-tools): public install/init; packaged build helpers; config/policy checks; policy/TLS; agent launch/config/attach; configure command-centre. Obsolete Python runtime modes do not return. | P/A registrations; current help/dispatch and helpers; Human/Host |
| Helper/automation surfaces: host preparation, host-package, codex package import/prefetch, guest-command stage, ssh-proxy, test-context, cli spec/reference/rust, guest-side launcher/entrypoint | Deliberate helpers/leaf help in section 2; retain current exact explicit output, validation and exits; suppress their routine chatter only when called by a human parent journey | Existing helper parsers/callers and format-specific tests; no new user workflow |
| [Selected assignment](https://github.com/craigbalding/safeyolo/issues/1716#issuecomment-7305297784), operator clarifications 18290–18292 and four-correction direction18313 | This single proposed artifact; command alignment retained, full interactions before implementation, one operator review | Existing native Factory publication/exact-output review; no duplicate lifecycle |
