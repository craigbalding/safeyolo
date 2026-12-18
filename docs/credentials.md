# Credentials and service access

Run these commands as the operator on the host. Start a fresh installed instance with the [installation and listener instructions](installation.md#install-and-start).
The examples use `$HOME/.safeyolo`, a running proxy, and its trusted
listener for Alice. Commands below edit and activate service policy through the
private Admin API. Keep the operator token, credential files and provider
authentication on the host.

## Store a local credential

For Slack, obtain a token for the account you intend Alice to use. The example
selects the installed `slack` service's `reader` capability: POST requests to
`/api/conversations.list`, `/api/conversations.history`, and `/api/users.list`.
Authorization maps the Slack HTTPS endpoint and selects Alice’s capability.
If Alice’s existing egress policy already permits that endpoint, omit
`--allow-agent-egress`. The flag adds network permission for Alice at the
selected endpoint. Credential policy and risky-route controls still apply.

In a host terminal, inspect the running service definition, then add the token:

```sh
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" services show slack
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" credentials add slack-account
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" credentials list
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" services authorize alice slack --capability reader --credential slack-account --account operator --allow-agent-egress
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" services authorized alice
```

`credentials add` prompts without terminal echo. It also accepts `--value-file`,
`--value-env` or piped stdin. Do not put the value in command arguments.
Add replaces an existing credential with the same name. List prints only its
name, type, expiry and external reference. Local use needs neither `op` nor
Python. Installation creates no vault and asks no storage question. The first
valid add, reference write or client import asks you to choose `local` random-key
storage or `passphrase` protection. To cancel before creation, enter `q`.
For a script or piped input, supply `--storage local` or `--storage passphrase`
on the first write. No backend is selected automatically.

When an operation creates its own secret, such as a host task's signing key,
prepare storage on the issuing host with `safeyolo credentials init`. Keep the
same instance or `--config` selection as that operation. The command offers the
same storage choice without requiring a placeholder credential. For a script,
use `credentials init --storage local` or `credentials init --storage passphrase
--passphrase-file FILE`. Then resume the original operation. Repeating init
preserves existing credentials and the selected storage type.

Both choices create encrypted `data/credentials.enc` and `data/credentials.key`
with mode 0600. Local storage keeps a marked random encryption key in the key
file and needs no password stretching. Passphrase storage keeps only a format
marker there. It never saves the passphrase or derived key. Enter and confirm
the passphrase at the hidden prompt, or use `--passphrase-file FILE` with a
host file that you protect. Never put a passphrase in command arguments.
Existing unmarked local keys retain their existing derivation and ciphertext;
unrelated legacy vault filenames are ignored. Reading does not migrate data.
An existing store keeps its type; `--storage` does not convert existing data.

Proxy readiness does not wait for storage creation or unlock. Operations that need
stored credentials load the vault on demand and fail closed if it is unavailable.
Ordinary proxy stop/start retains these files and service authorization.
Passphrase storage starts locked after each proxy restart. On the host, after
starting that instance, run:

```sh
safeyolo credentials unlock
```

The command prompts without echo and unlocks only the running proxy process.
Use `credentials lock` to require another explicit unlock. Independent traffic
and credential-leak controls remain ready while locked. A passphrase-protected
CLI read, removal or write also needs the passphrase, even if the proxy is
unlocked. Those commands accept `--passphrase-file FILE` for noninteractive use.
A successful passphrase write unlocks the current proxy. If the proxy is stopped,
start it and run `credentials unlock` before using stored credentials.
1Password secret values remain in 1Password; reference metadata uses the selected
local store and the existing host provider resolves values after authorization.

`services authorized` shows Alice’s capability, endpoints, account and
credential reference. An agent obtains its own `sgw_` token, when required,
from the authenticated Agent API `GET /gateway/services`. The trusted listener
identifies the agent. Send the token in the declared auth header of
`credential: inject` endpoints. For a `credential: none` endpoint, persistent
authorization permits requests without a gateway token. Run authorization
requires its scoped token. SafeYOLO removes the token before delivery and checks
the agent, capability and network policy in both cases.
Catalogue activation and proxy restart can mint new tokens.
Fetch the current token after either change.

An allowed request receives the service's response. Bob, another destination,
and a method or path outside the capability cannot use Alice's token. An upstream
service can still reject a token whose vendor permissions are insufficient.

## Unknown bearer credentials

With the default credential controls, a nonempty `Authorization: Bearer` value
that matches no known credential rule uses `unknown_secret`. Bearer detection
does not depend on entropy. Short, repetitive and placeholder bearer values
also require approval unless policy permits them. This enforces the existing
unknown-credential requirement even when a token fails the entropy heuristic.
The check also applies to bearer values in service requests before credential
injection.

Review the reported fingerprint and destination before granting an approval.
An exact-token approval applies to that token and destination. A replacement
token needs its own approval unless another applicable policy permits it.
Token shape and claimed issuer do not establish permission. This behavior
does not add automatic approval for Codex subscription OAuth tokens. The
[credential controls](settings.md#named-policy-controls) retain header
selection, exclusions, enablement and warn mode.

## Pull public images and OCI artifacts from GHCR

With default credential policy, public pulls from GitHub Container Registry
(GHCR) need no credential approval when the client obtains its anonymous bearer
token through the same running SafeYOLO proxy. This applies to images and
Open Container Initiative (OCI) artifacts. Ordinary network permission must
allow the download destinations.
The client follows the registry's authentication challenge and requests its
own token. SafeYOLO does not obtain or refresh tokens for the client.

SafeYOLO recognises a token only after a verified HTTPS exchange at
`https://ghcr.io/token`. The final GET request sent upstream must have no body
or trailing headers. It must have no authentication headers, cookies or
injected credential. Its service must be `ghcr.io`, and each repository scope
must request only `pull`. A token with no
repository scope can cover registry discovery only. The standard `client_id`
and boolean `offline_token` parameters and an empty `account` are supported.
Other query parameters do not establish anonymous issuance. An authenticated
exchange or a token's shape alone does
not establish anonymous issuance.

The exact observed bearer can then be reused for HTTPS GET and HEAD requests
to GHCR's registry discovery endpoint and the named repositories' manifests,
blobs and tag lists. Replacement tokens from qualifying exchanges work the
same way, including concurrent requests. Redirects do not extend the token's
trusted origin or credential destination. Explicit credential permissions,
network policy and inspection of other secrets still apply. Authenticated or
private pulls, other destinations, other repositories and write operations
retain ordinary credential-policy handling.

Recognition stores only token fingerprints and repository scopes in memory,
with at most 256 tokens, 16 repository scopes per exchange, and a 15-minute
local retention window. An earlier expiry reported by GHCR shortens that
window. GHCR can omit expiry metadata; the local window is a cache limit,
not a verified token lifetime. Tokens are opaque and their internals are not
decoded. Token response capture is limited to 64 KiB and token values to
16 KiB; larger or malformed responses retain ordinary handling. Recognition
does not add token fingerprints to persistent policy or approvals.

A token cached by a client before SafeYOLO observed its issuance, after cache
eviction, or across a proxy restart retains ordinary credential-policy
handling. Clear that client's cached registry token or start a fresh client
session, then repeat its anonymous token exchange through the proxy to restore
automatic recognition. Registry login credentials and personal access tokens
retain their existing approval requirements.

## Keep coding-client provider tokens on the host

The opt-in [coding-client gateway integration](coding-client-gateway.md) uses
`credentials import-client` and scoped service tokens with native Codex or
Claude Code. The host stores and renews the selected provider login; the guest
receives its gateway token. The guide records the tested client versions,
subscription limits and platform. The client-held Codex flow below retains its
existing scope.

## Use Codex with a ChatGPT subscription

Codex supports [ChatGPT subscription authentication and OpenAI API key
authentication](https://learn.chatgpt.com/docs/auth). These are different
credentials. SafeYOLO's `openai` detector recognises `sk-proj-` and
`sk-svcacct-` API keys. A grant for `openai:*` does not identify or approve a
ChatGPT subscription OAuth access token.

Current source's `agent launch . --harness codex` offers this authorization
before client startup. The installer uses the same choice with
`--launch --harness codex`, without an extra import shell command. See the
[installation reference](installation.md#public-bootstrap-availability) for
login choices, copying, repeat behavior and release limits. The command below
remains available for explicit administration.

For the supported subscription paths, an operator can authorize an explicitly
selected login through the existing encrypted credential vault. On the operator
host, use the instance's CLI, an existing agent with a unique `agent_id`
in policy, and a trusted `auth.json` input selected before the guest can replace
its contents. In this example, `alice` is that agent and
`/secure/codex/auth.json` is the selected host input. Keep credential values out
of command arguments and output.

```sh
safeyolo credentials import-codex codex-alice --agent alice --auth-file /secure/codex/auth.json
```

The command stores the exact access and refresh pair with the agent's identity
and the supported issuer/client binding. It prints the agent and credential
name, never token values. It grants proxy authorization; provision the client's
login through the existing trusted workflow before launching the client.
An adoption marker or a guest-writable login file does not create this authority.

The default authorization is persistent until the record is removed, replaced,
or reaches an explicitly supplied `--expires-at` time. `--scope run` instead
binds the import to the agent's current independently verified sandbox run.
A stopped or replaced run cannot inherit it. To revoke an import, run
`credentials remove codex-alice` with the same instance CLI. Explicit
credential permissions, including deny and prompt, network policy, and inspection
of other secrets still apply.

The supported native Codex transport uses a JSON refresh POST to
`https://auth.openai.com/oauth/token` with the default Codex client ID. SafeYOLO
checks the exact imported or observed refresh credential and complete verified
TLS exchange.
It records keyed digests of present access/refresh replacements in the same
encrypted record before releasing the response body. An omitted field retains
the existing recognition. Codex performs renewal and persists its own client
state. Malformed, duplicate, incomplete or oversized successful refresh responses
do not establish a replacement and are refused. Token response capture is bounded
to 64 KiB. An unsupported refresh request or an additional authentication header
does not establish replacement authority.

Access recognition is limited to HTTPS on `chatgpt.com:443`: account-check and
usage GET requests, Codex models/rate-limit GET requests, and Codex response POST,
compact POST and response WebSocket GET paths. It also covers the native Codex GET
paths `/backend-api/plugins/featured`, `/backend-api/ps/plugins/installed`,
`/backend-api/ps/plugins/suggested/codex`, `/backend-api/ps/plugins/list`,
`/backend-api/ps/plugins/tooling-state/turtle`,
`/backend-api/wham/rate-limit-reset-credits`, `/backend-api/wham/security-setup`
and `/backend-api/wham/settings/user`. It does not cover custom or
regional endpoints selected by client configuration, unrelated paths, arbitrary
methods, or other OpenAI services. Only exact imported or observed credentials
receive this recognition. The issuer still decides whether a token is valid.

Recognition also covers POST `/backend-api/codex/analytics-events/events` on
`https://chatgpt.com:443`. Codex uses this route for its configured analytics.
Analytics is optional: the supported Codex setting `analytics.enabled = false`
disables the analytics event queue. SafeYOLO does not change that setting. See
the [Codex analytics client](https://github.com/openai/codex/blob/8e68a98ef03cdde76d2e6800791ebdf1b3b95b24/codex-rs/analytics/src/client.rs#L240-L250).

On POST `/backend-api/ps/mcp` at the same HTTPS origin, recognition covers only
Model Context Protocol (MCP) startup and tool discovery: `initialize`,
`notifications/initialized` and `tools/list`. The proxy checks one complete
JSON-RPC 2.0 message with an `application/json` content type and a body of at
most 64 KiB. Batches, encoded bodies, trailers, malformed messages and other
MCP methods retain ordinary credential handling. In particular, this recognition
does not authorize `tools/call` or access to an app's data. Explicit credential
and network policy still apply to every recognized operation.

The encrypted imported pair, replacement digests and authorization scope survive
proxy restart. Recognition stops after revocation, expiry, an agent identity
change, or the end of a run-scoped authorization. A replacement made without a
qualifying observed exchange retains ordinary handling. SafeYOLO never rescans
guest replacements to create or repair authorization.

With the [default bearer controls](#unknown-bearer-credentials), an unrecognised
`Authorization: Bearer` value uses `unknown_secret`, regardless of entropy.
Detection does not verify a JSON Web Token (JWT) signature, issuer or audience.
A claimed issuer, token shape, matching regular expression or destination alone
provides no authority. No entropy adjustment or custom classifier is needed.

When trustworthy issuance evidence is unavailable, use the manual approval
fallback. Keep `unknown_creds = "prompt"` for the intended destination.
For example, if your authorised Codex traffic uses `chatgpt.com`, merge this
field into that host's existing table in a copy of your host `policy.toml`:

```toml
[hosts."chatgpt.com"]
unknown_creds = "prompt"
```

Use the destination recorded for your client; this example does not authorise
another OpenAI service or a client-selected URL. The fragment grants no network
access. Preserve existing network permissions, credential denials and other
host fields. [Check and apply the candidate](installation.md#check-show-and-apply),
then retry the client's request. With network access permitted and blocking
credential controls active, an unapproved bearer returns HTTP 428 with a
credential fingerprint. An explicit denial returns HTTP 403.

On the host, inspect the reported agent, destination and fingerprint in the
pending credential approval or the `security.credential_guard` audit event.
Use `services approvals` to read pending records. `logs --agent WORKER --lines
50 --json` returns complete selected audit events; replace `WORKER` with your
agent's name. Match the event's `request_id`, `agent` and `host` to the client's
request, then read its `details.fingerprint`.
Do not extract or share a token or Codex authentication file to obtain the
fingerprint.

For the installed instance at `$HOME/.safeyolo`, replace `FINGERPRINT` with the
reported `hmac:` fingerprint and `HOST` with the intended destination. Approve
only the token and destination you intend to permit:

```sh
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" credentials approve FINGERPRINT --destination HOST
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" policy show
```

Wait for `saved_matches_active` to be true, then let the client retry.
The exact-fingerprint grant covers that token at the chosen host. It is a
host-policy grant, not an agent-specific grant or proof of issuer or account.
It does not constrain the method or path. Existing network permissions,
explicit credential denials and inspection of other secrets still apply.

Let Codex manage login and refresh. A replacement access token needs its own
approval; approval of the preceding token does not cover it. This fallback
does not provide approval-free rotation or prove that the upstream service will
accept a token. Keep approvals when per-token provenance cannot be established.
Setting `unknown_creds = "allow"`, excluding `Authorization` from inspection,
or granting a custom token family would permit values without proving their
issuer or intended use.

## Use a 1Password reference

On the host, follow [1Password's installation and authentication instructions](https://developer.1password.com/docs/cli/get-started/)
for your chosen method. Verify the host installation with `op --version` and
check that the selected account can read the intended item.
Local setup remains independent of this optional configuration.

Replace `/absolute/path/to/op` with that host executable. Replace
`op://VAULT/ITEM/FIELD` with the item's nonsecret reference. Configure the
executable, then restart the proxy using the installation instructions
so the running process inherits the host's authentication environment:

```sh
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" credentials provider --executable /absolute/path/to/op
```

After restart, register the reference and authorize Alice:

```sh
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" credentials reference slack-external --provider onepassword --reference op://VAULT/ITEM/FIELD
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" credentials list
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" services authorize alice slack --capability reader --credential slack-external --account operator --allow-agent-egress
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" services authorized alice
```

SafeYOLO stores the reference in the same encrypted store. The proxy invokes the
configured host executable with [op read --no-newline](https://developer.1password.com/docs/cli/reference/commands/read/)
only after route and approval checks. The resolved value is transient; SafeYOLO does not store it
as a local credential. Keep 1Password authentication out of guest environment
variables and mounts. Provider commands, item selection and executable selection
are host choices; the guest supplies only a minted service token.

An unavailable executable, rejected read, missing item or ten-second provider
timeout returns a secret-free 503 diagnostic. The credentialed origin receives
no request. There is no substitution with a local credential. Repair host
authentication, the executable or the reference, then retry. Local credentials
continue to work independently.

## GitHub Git HTTPS access

On the host, configure and authenticate `op` as described in
[Use a 1Password reference](#use-a-1password-reference). Select the field that
contains a fine-grained GitHub personal access token (PAT). The PAT needs access
to the intended repositories and GitHub permissions for the intended operations.
Replace `op://VAULT/ITEM/FIELD` below with that field's reference. Alice must
already be a configured agent.

```sh
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" credentials reference github-pat --provider onepassword --reference op://VAULT/ITEM/FIELD
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" services authorize alice github-git --capability push --credential github-pat --allow-agent-egress
```

The first credential write selects storage as described earlier. An existing
local credential can replace `github-pat` without changing the Git workflow.
The built-in `fetch` capability permits clone and fetch. The `push` capability
also permits push; existing risk policy determines whether push requires
approval. Neither capability grants GitHub permissions absent from the PAT.

The built-in routes cover all repositories available to the selected PAT.
To permit fewer repositories, override the `github-git` service in the host's
configured `gateway_services_dir`. A standard native installation uses
`$HOME/.safeyolo/data/services`. Copy the built-in definition from
`$HOME/.safeyolo/assets/services/github-git.yaml` if no override exists.
In the override, replace each `/*/*.git/` prefix in capability and risk routes
with the intended lowercase owner and repository, such as
`/craigbalding/safeyolo.git/`. Keep `github_git: true`, Basic authentication and
the push risk route. The normal catalogue watcher activates a valid override;
`services show github-git` shows the accepted definition. A broader PAT does
not bypass these routes.

When the updated guest starts, SafeYOLO configures a Git credential helper for
`https://github.com`. Existing guests need a stop/start to stage the helper.
The helper reads Alice's current minted gateway token from the Agent API. It
returns that opaque token as the Basic-auth password and does not save Git's
`store` or `erase` inputs. The helper receives no PAT or `op` authentication.
Existing Git helpers remain configured.

In Alice's guest, use a normal GitHub HTTPS remote:

```sh
git clone https://github.com/craigbalding/safeyolo.git
cd safeyolo
# After preparing the intended commit:
git push
```

For each authenticated smart-HTTP request, the gateway derives the repository
and operation from the request path and query. Both ref discovery and the pack
request use the canonical POST path for policy and grants:

| Git operation | Canonical policy and grant path |
| --- | --- |
| Clone or fetch | `/craigbalding/safeyolo.git/git-upload-pack` |
| Push | `/craigbalding/safeyolo.git/git-receive-pack` |

Repository names are canonicalized to lowercase with a `.git` suffix. Remote
URLs without that suffix work too. Duplicate or ambiguous service queries and
noncanonical encoded paths fail closed. This integration covers Git smart HTTP;
Git Large File Storage uses separate endpoints and needs its own service policy.

If risk policy requires approval, `safeyolo watch` identifies Alice and the
repository, for example `alice wants to push to craigbalding/safeyolo`.
In a terminal, select the displayed request number to inspect its canonical
scope. Use `approve once`, `approve session`, `approve remembered`, or `reject`
for an offered decision. Approval does not retry Git. The direct
`approvals approve ID --option session` and `--option remembered` commands
select the other offered lifetimes. A blocked Git command
must be retried after approval. For the equivalent explicit host command:

```sh
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" services approve alice github-git POST /craigbalding/safeyolo.git/git-receive-pack --lifetime once
```

Ref discovery retains a once grant. A successful HTTP pack response consumes
it; Git can still report an application-level ref rejection. Session and
remembered grants retain their existing lifetimes. Denial does not read the
provider or inject a PAT. After authorization, the host resolves the configured
reference and replaces the opaque Basic password with the PAT. The upstream
username defaults to `x-access-token`; a Basic service can set `auth.username`.
Provider errors return the existing nonsecret diagnostics. All other network,
credential, capability, route and grant checks still apply.

## Authorization, binding and risk approval

Authorization selects an agent, capability, account and credential. A capability
with a contract can also require operator-approved binding values. Save those
values as a JSON object in a host file, then use `services bind AGENT SERVICE
CAPABILITY --bindings FILE`; `services show` supplies the contract's required
names and types. Bind derives the template and grantable operation names from the accepted
catalogue, matching the existing agent binding path. Binding does not add service
authorization. The running proxy activates the binding with its policy and
grant view. After an offline edit, wait for `policy show` to report
`saved_matches_active` and fetch the current service token.

Credential policy can also prompt after identifying the injected credential.
Read `services approvals` and inspect the credential fingerprint and destination.
Use `credentials approve FINGERPRINT --destination HOST` to approve that
credential for the reported destination through the existing baseline approval
operation. Wait for `policy show` to report `saved_matches_active`, fetch the
current service token and retry. This grants no service capability or risk approval.

A risky route can require a separate approval. Use `services approvals` to read
pending requests. After checking the reported agent, service, method and path,
use `services approve AGENT SERVICE METHOD PATH --lifetime once`. Lifetimes are
`once`, `session` and `remembered`. The running proxy publishes durable grants
with the successfully activated policy. Saving a grant alone does not change
ordinary authorization. A rejected update retains the last working policy and
grants. After an offline edit, wait for `policy show` to report
`saved_matches_active`. The agent retries after approval. A grant
does not widen the capability or replace binding. Inspect and revoke grants
with `services grants` and `services revoke-grant ID`.

Credential-free services omit `--credential`. Sandbox-hosted services retain
their trusted caller headers and provider transport; an unavailable provider
does not fall back to ordinary network delivery. Use `--host` when a definition
has no default host. A host with a port retains that explicit egress constraint;
the service mapping uses its hostname.

If an approved service has no allow rule for the requested route, use the
[temporary route approval flow](service-route-approval.md). The agent first
reconsiders the host-recorded challenge. Explicit escalation creates a canonical
operator approval; approving its finite `run` option permits an explicit retry
with the existing credential. A direct risky-route grant does not override
missing admission or an explicit denial.

## Catalogue changes and removals

The installer selects built-in definitions in `assets/services` and
operator definitions in `data/services`, relative to the instance root.
Standalone `safeyolo init` creates `builtin-services` and `services` instead.
The two configured catalogue paths select the directories the proxy watches.
Operator definitions replace builtins with the same service name.
`services list` and `services show` read the running process's accepted catalogue.
The existing watcher activates valid definition changes with policy. If a
definition is malformed, the previous catalogue and policy remain active.
Both commands show the latest catalogue reload result. `services show NAME`
labels the displayed definition as accepted and shows its source and routes.
If a reload was rejected, readback gives the reason and affected source files.
Saved edits are not active until a later reload is accepted. An unchanged
policy apply can succeed while the catalogue still retains an older definition.
The JSON output and `GET /admin/services` include `catalogue_reload`, with the
latest attempt time and last acceptance time in Unix milliseconds. These times
describe reached attempts; they do not prove that the files remain unchanged.

The loader includes hidden files whose names end in `.yaml`. A hidden YAML
backup that declares the same service name as another file in that directory
rejects the whole candidate catalogue. Keep backups outside the service
directory or use a non-YAML suffix, such as `.bak`. After correcting the files,
use `services show NAME` on the same instance to confirm an accepted reload and
the intended routes. The watcher checks again automatically.
Remove the override to select the built-in definition again.

To remove Alice's Slack access while retaining the local credential for another
use, run the first command below. To remove the credential itself, run the
second command. Both changes affect subsequent requests without a proxy restart:

```sh
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" services revoke alice slack
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" credentials remove slack-account
```

Revocation stops use of that service binding. Credential removal causes remaining
bindings to fail without injecting a stale value. Other permitted nonsecret
requests remain usable. The commands replace Python `vault`, `services`
and `agent authorize/revoke`; no vault migration is provided.

For retained OAuth, `credentials add --type oauth2` accepts an expired access
token and host files for `--refresh-token-file` and `--client-secret-file`, plus
`--token-url`, `--client-id` and `--expires-at`. A service definition with
`refresh_on_401: true` uses the existing refresh owner before injection.
The name retains the existing behavior: refresh occurs on expiry before delivery.
