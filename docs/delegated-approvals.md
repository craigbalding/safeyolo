# Delegate approval decisions

For guided reviewer, beneficiary and scope selection without proposal files,
use [the configuration journey](federation-setup.md#configure-approval-reviewers-separately).
The explicit interfaces below retain structured output and the full scope model.

A host operator can let named local or qualified remote reviewer agents decide
network, credential, service authorization, contract binding, gateway route,
existing local Coord room access and desktop presentation requests for named
workers. Any one eligible reviewer can decide. This does not give the reviewer policy administration, a worker's
credentials, or the permissions that it can issue.

Use the native host CLI and Agent API. The requesting and deciding agents must
have a current native sandbox generation with a matching durable identity and
live backend. Names are display and configuration handles. Headers, JSON
identity fields and possession of an Agent API bearer cannot select an agent.
An unverified run cannot receive or exercise a delegated permission. A remote
reviewer's instance authenticates its current run at admission. The worker,
canonical approval and issued permission remain owned by the destination.

## Configure and preview

On the host, select the running instance with `--instance-dir PATH`. Run
`safeyolo --instance-dir PATH status` to obtain the configured names and durable
IDs. The two guests must already exist. Replace the names, IDs, destination and
ports in this example with the intended local agents and destination.

Save `proposal.json`:

```json
{
  "expected_revision": null,
  "delegation": {
    "reviewers": [{"name": "reviewer", "agent_id": "ag-22222222222222222222222222222222"}],
    "beneficiaries": [{"name": "worker", "agent_id": "ag-11111111111111111111111111111111"}],
    "scopes": [{
      "type": "network_egress",
      "host": "build.example.test",
      "ports": [8443],
      "all_ports": false,
      "actions": ["request", "connect"]
    }],
    "expires_at": null,
    "grant_seconds": null,
    "gateway_once": true,
    "acknowledgment": null
  }
}
```

`expires_at` bounds the delegation. A null value leaves it configured until
change or revocation. `grant_seconds` optionally bounds each issued permission,
starting at its decision. A null value permits the worker's current run.
Stopping or replacing that run ends its access. Gateway grants retain their
existing expiry; desktop preview sources always have a finite lifetime.
Pending-request expiry is separate from both limits.
Checks reject a `grant_seconds` value whose expiry cannot fit the supported
timestamp range. Supported long lifetimes remain available.

Preview the exact proposal before applying it:

```sh
safeyolo --instance-dir PATH approvals delegation preview local --file proposal.json
safeyolo --instance-dir PATH approvals delegation check local --file proposal.json --json > preview.json
```

The preview shows the before and after configuration, deciding agents,
beneficiaries, scope, lifetimes, warnings and known independent permissions.
Unknown effects remain explicit. Port 443, GET and a capability name do not
establish business safety. Known worker write paths into reviewer startup files
are warnings. A shared source workspace alone does not imply such a path.

The `authority.considered` report uses the same owner-backed calculation as
[support previews](peer-support.md#inspect-upstream-and-downstream-authority).
Select an explicit `authority.owners` inventory to inspect other owners through
their authenticated NATS routes and destination-approved disclosure. Omission
selects local coverage. The report shows typed deciding effects, supporting
paths, common controllers and unknown boundaries. Partial coverage cannot
establish reviewer independence. Apply recollects the evidence; a changed report
returns HTTP 409 for inspection and acknowledgment. The report does not become
a permanent condition on the delegation or its runtime permissions.

After inspecting these findings, create the apply input from the host's `after`
projection. This keeps its definition revisions and acknowledges this specific
proposal. The following command changes only the local proposal file:

```sh
python3 - <<'PY'
import json
from pathlib import Path
original = json.loads(Path('proposal.json').read_text())
preview = json.loads(Path('preview.json').read_text())
original['delegation'] = preview['after']
original['delegation']['acknowledgment'] = preview['acknowledgment']
original['authority'] = preview['authority']
Path('proposal.json').write_text(json.dumps(original, indent=2) + '\n')
PY
safeyolo --instance-dir PATH approvals delegation apply local --file proposal.json --json
safeyolo --instance-dir PATH approvals delegations --json
```

No generic force flag bypasses checks. Stale revisions, unknown fields,
self-benefit and unsupported bounds fail before mutation. Policy reloads also
validate the stored delegation and permission records. The host stores named
delegations in `approval_delegations` in `policy.toml`; use the preview and
apply commands to produce their encoded records.

## Remote reviewers

For a reviewer on instance A and workers owned by instance B, configure
[scoped NATS connectivity and trust](coord-reference.md#collaborate-through-a-home-safeyolo).
On B, use the same delegation preview and apply workflow. In `reviewers`, add
A's durable `instance_id` to the selected reviewer's own durable `agent_id`:

```json
{"name": "remote-reviewer", "agent_id": "ag-22222222222222222222222222222222", "instance_id": "INSTANCE_A_ID"}
```

The name is B's display handle. Choose a handle distinct from B's local agents.
The preview fills `peer_epoch` from B's current trust. Apply registers this
qualified reviewer without creating a room. Keep the complete `after`
projection when acknowledging the preview. Beneficiaries remain local to B.
Trust, room membership, factory direction and peer repair grants do not grant
approval reads or decisions.

Inside A's selected reviewer, use `list_approvals(home="primary")`,
`read_approval(home="primary", approval_id=ID)` and
`resolve_approval(home="primary", approval_id=ID, delegation=NAME,
option=OFFERED_OPTION, decision="approve")`. The equivalent API routes accept
`?home=primary`. Identity and current source run come from A's authenticated
ingress. B rechecks its delegation, peer trust, worker run and complete option.
The request and any resulting permissions stay in B's canonical approval store.
No human credential or worker token is sent to the reviewer.

B's existing private attention feed carries `approval_review` references for
eligible remote reviewers. Select B in `wait_for_coord` using its durable
instance ID and verified cursor. References contain no worker traffic or
request reason. Read details through B's approval API. The references use the
existing NATS subscription and retained notification path. They do not require
a shared room or another polling loop. On restart or reconnect, reconcile
B's canonical pending list as well as its attention cursor.
Broker reference retention does not change a canonical pending request's
deadline. B resolves its pending review references under current deciding
authority even after the corresponding broker reference is gone.

If a request is outside every current deciding delegation, the remote read or
decision is refused. The request remains available to B's human operator.
Ask that operator to inspect the canonical request and choose an exception or
change the delegation after preview. An unrelated human exception does not
block independently authorized work. Keep required approvals for that work
intact.

For an otherwise authorized remote identity, an out-of-scope approval read
returns HTTP 404. A valid decision request that fails the deciding-authority
check returns the generic HTTP 409 response, `decision unavailable or authority
changed`. This refusal does not change the approval or issue permission.
An identity without the required peer authorization is refused earlier with
HTTP 403. Preserve the actual response; a decision refusal need not use the
same status as a read refusal.

After a lost decision reply, read the canonical request before another
decision. Revoking peer trust ends its remote
deciding authority and derived permissions. Re-trusting A does not reactivate
the old delegation; preview a new trust epoch.

## Select scope

Each `scopes` entry uses one of these shapes:

| Type | Fields and actual effect |
|---|---|
| `network_egress` | `host` is a supported destination pattern. `ports` and `all_ports` are required. Select either a nonempty port list with `all_ports: false`, or an empty list with `all_ports: true`. `actions` contains `request`, `connect`, or both. Each decision issues the canonical destination, port and action, rather than the whole envelope. Ordinary requests can reuse that permission across methods and paths. Existing budgets remain. |
| `credential` | `host` is an exact destination. `fingerprints` contains exact `hmac:` fingerprints. Each decision permits those observed fingerprints only for the worker's current run. It covers all ports, methods and paths at that host. It does not change persistent per-agent credential policy. Port, operation, family and once bounds are unsupported and rejected. Network and service controls still apply. |
| `service_authorization` | `service`, `capability`, `account`, `credential` and `resources` bound the envelope. The credential is an exact host-store reference, or an empty string for a credential-free service. Preview fills `credential_binding` with the current definition fingerprint. Each grant authorizes only the selected worker run and resource paths. Capability routes, network policy, credential resolution, contract binding and risky-route approval remain separate checks. |
| `contract_binding` | `service`, `capability` and `template` are exact. `bound_values` maps each permitted binding field to a nonempty list of complete JSON choices. `grantable_operations` lists supported operation names. One scope must contain every submitted value and selected operation. Only the worker run receives the derived binding. Existing operator bindings and all other access checks remain. |
| `gateway_route` | `service`, `capability`, `method`, `path` and optional `binding_id` bound the envelope. Supported method/path patterns can cover several routes. Each issued grant binds the canonical method and literal path, current service/capability/binding definitions and worker run. It does not bind an exact payload. Existing service authorization and contract checks remain. |
| `coord_room` | `room_id` selects one existing local room. `participants` lists exact `principal_kind`, `principal_id` and explicit `permissions` for the maximum audience. Include every existing participant and each beneficiary's maximum rights. `permissions` bounds newly issued worker rights: `send`, `receive`, `page_operator`, or an explicit combination. Each decision grants only the selected rights for that worker's trusted run. |
| `desktop_present` | `run` selects one exact worker incarnation. `presentation` selects the host's configured `local` or `tailnet` route. `browser_urls` lists exact optional URLs; `null` permits no navigation. Alternatively, select `any_browser_url: true` with an empty URL list. `max_ttl_seconds` bounds the finite preview lifetime, from 1 through 86400 seconds. Setup preview fills the current `instance_id` and `configuration_revision`. One scope must contain the entire action. |

Wildcard destinations, all ports, reusable access, multiple reviewers and
reciprocal approval relationships have specific preview warnings. They remain
usable after the proposal is acknowledged. The selected request must fit
entirely within one current delegation. Two partial delegations cannot be
combined to approve it.

## Delegate desktop presentation

On the owning host, configure a working local display and browser opener, or
the existing gated Tailscale presentation route. Prepare the worker's managed
desktop capability. The reviewer needs its own current run and existing
attention room. It does not receive a desktop URL, unlock code or viewer session.

Use `safeyolo --instance-dir PATH agent status worker` to obtain the worker's current
`run_id`. Use the durable agent ID from the configured worker. In the proposal
above, replace `scopes` with this shape and replace the example identity and run:

```json
[{"type":"desktop_present",
  "run":{"agent":"worker","agent_id":"ag-11111111111111111111111111111111",
         "run_id":"0123456789abcdef0123456789abcdef"},
  "presentation":"local","browser_urls":[null,"about:blank"],
  "any_browser_url":false,"max_ttl_seconds":900}]
```

Preview and apply this proposal through the existing commands. Copy the host's
complete `after` projection, including instance and configuration revisions,
before acknowledging it. For broader browser navigation, explicitly select
`any_browser_url: true` and `browser_urls: []`. The preview explains that this
permits every URL the presenter validates, including future destinations.
Network and credential controls still apply inside the guest.

The worker requests `desktop.present` through `POST /operator-actions`, using
its own Agent API token and typed parameters. `POST /desktop/present` accepts
the same parameters without an action wrapper and uses the same canonical
record. An eligible reviewer reads the reference and selects the offered
`once` option. The host rechecks the full action, exact run, instance, exposure,
URL, lifetime and current configuration. It then starts or reuses the existing
desktop and gate, optionally navigates the guest browser, and opens the local
host browser or uses the configured tailnet route. A refused decision creates
no lasting policy deny and leaves existing preview sources unchanged.

The decision preview reports whether a gate can be reused and how many active
sources it already has. The new source expires at the earliest of the requested
TTL, `grant_seconds`, delegation expiry and any pending-request expiry. Its
finite interval starts at the canonical decision; desktop startup consumes
part of that interval. These limits remain distinct in setup and decision
previews. A null delegation expiry does not make a desktop source permanent.

On the operator host, use `approvals show ID` to recover an active presentation's
URL and current unlock code. This read neither replays the action nor extends
its authority. If the code has already been consumed, the existing authenticated
browser session remains usable. The explicit `safeyolo --instance-dir PATH agent present worker`
command remains the operator recovery path when the reviewer is offline;
it adds an independent operator source. `started` records that execution
completed. `preview_active` reports current source activation, or null while
the owner is busy; the saved receipt alone does not prove current access.

Each source retains its approval, delegation/revision, worker run and expiry.
Narrowing, revocation, expiry, run replacement and relevant host configuration
changes invalidate derived authority. Other independently valid sources remain.
Each new preview HTTP request checks authority. The owner checks active sources
every 250 ms. When no valid source remains, it refuses future access, disconnects
admitted viewers and retires its Tailscale session on the next check. It does
not stop an independently running guest desktop. Browser opening and disclosed
content cannot be undone.

Proxy restart does not recreate a preview from its receipt. An interrupted
execution reports `outcome_unknown`; inspect the preview and guest before a
new request. Duplicate decisions and lost-response retries do not replay an
opener, browser navigation or Serve mutation. Presentation secrets remain on
the operator path in every case.

## Delegate existing local room access

On the owning host, prepare the room with the ordinary `coord room create`
command if needed. Room creation remains operator-only. Obtain its exact ID
with `safeyolo --instance-dir PATH coord room list`. Inspect the current participants
with `safeyolo --instance-dir PATH coord status ROOM`; the JSON agent entries include
`room_permissions`. Replace the example room
ID and worker ID below. The operator entry and every current agent participant
must appear with their existing rights. Add the intended worker's maximum
rights. A reviewer needs deciding authority and its existing `REVIEWER-agent`
attention room; the reviewer need not join the target room.

Use this scope in the proposal from the configuration procedure:

```json
{
  "type": "coord_room",
  "room_id": "rm-33333333333333333333333333333333",
  "permissions": ["receive", "send", "page_operator"],
  "participants": [
    {"principal_kind": "operator", "principal_id": "operator", "permissions": ["receive", "send", "page_operator"]},
    {"principal_kind": "agent", "principal_id": "ag-11111111111111111111111111111111", "permissions": ["receive", "send", "page_operator"]}
  ]
}
```

Preview, acknowledge and apply the proposal through the existing commands.
The preview shows the maximum rights, audience, lifetime and independent
access. A reviewer cannot also be a newly authorized beneficiary. Unchanged
independent reviewer membership is permitted. Other approval scope types
cannot authorize room access.

In the worker's native Coord MCP session, replace `ROOM` with that existing
room's name and choose a new operation ID. For receive-only access, call:

```text
request_room_access(room_name="ROOM", permissions=["receive"], operation_id="room-access-1")
```

The Agent API equivalent is `POST /api/coord/request-access` with those three
fields. Ingress supplies the worker identity and run. A caller cannot request
another agent's membership or supply its own audience. The response contains
the canonical approval ID and status. It does not expose room contents or
participants to the nonmember. The eligible reviewer receives a reference,
then uses `read_approval` and `resolve_approval` with the offered `run` option.
Canonical inspection shows requested and newly added rights, the actual
audience, current participants, matching maximum envelopes and lifetime.
After approval, the worker retries `join_room`, `read_room` or `send`.

Receive exposes retained history and authorized native work, signals, state
and brief objects. Send plus receive enables the existing work and signal
mutations. `page_operator` enables existing operator paging. Regrant exposes
history that remains retained, including messages from before the grant.
Already disclosed content cannot be retracted.

Changing or revoking a delegation removes its own derived sources. Other
valid sources and independent operator grants remain. Ordinary `coord revoke`
removes all room sources for the selected agent. Current policy, audience,
durable identities, worker run and expiry are checked at each disclosure or
mutation boundary, including pending waits and existing connections. A new
run does not inherit a previous run's grant. A proxy restart does not renew
the recorded lifetime. A changed independent room roster requires a new
delegation preview before further delegated decisions.

If attention or the reviewer is unavailable, the operator can inspect and
resolve the same ID with `approvals show`, `approvals explain` and
`approvals approve ID --option run`. Use `approvals list` to recover an ID.
After a lost response, inspect the canonical approval before another decision.
A membership prepared before policy publication is inert. The original
reviewer preparation and expiry govern a recovered publication. The operator
can finish the same pending ID while that original authority remains valid,
even when the reviewer is offline. The canonical result identifies the final
decider separately from the grant's original reviewer provenance. If the
preparation expired or its authority changed, request a new approval with a
new operation ID. An approved record with
`grant_active: false` does not establish current room access; inspect the
saved policy and source before making a new request. Neither a retry nor an
approved receipt recreates a missing or revoked source.

For an installed acceptance run, use the owned Ubuntu/systrap venue described
under [Exercise the real reviewer workflow](#exercise-the-real-reviewer-workflow).
Prepare two running owned guests with matching native guest and Coord assets,
the reviewer's existing attention room, and an existing target room containing
only its operator member. Replace `ROOT`, `FULL_COMMIT` and `ROOM` with the
disposable installation, verified installed source and target room. From the
driver checkout, run:

```sh
python3 tests/blackbox/installed_shared_approvals.py \
  --config-dir ROOT --transport-cli ROOT/bin/safeyolo \
  --native-cli ROOT/bin/safeyolo --native-proxy ROOT/bin/safeyolo-proxy \
  --commit FULL_COMMIT --delegated-room ROOM
```

The driver uses actual guest requests and native approval tools. It starts no
model session. It checks reference-only attention, history, receive-only refusal, message exchange,
paging, revocation and worker restart. The driver restores policy and stops
the owned guests and proxy after the run. Source tests separately exercise
races, publication failures, narrowing, expiry and pending waits.

## Delegate service authorization

On the host, configure the service definition and store its credential through
the normal `services` and `credentials` commands. The reviewer does not need
service access. In the proposal above, replace `scopes` with the intended
service envelope. For example, a configured `mail` service can use:

```json
[{"type":"service_authorization","service":"mail","capability":"reader",
  "account":"work","credential":"mail-token","resources":["/messages/*"]}]
```

Use the same preview, acknowledgment and apply commands. Keep the host's
`credential_binding` and `definition_revisions` in the apply input. If a relevant
credential or service definition changes, preview again without the old binding,
definition revisions and acknowledgment. The account is the gateway's configured
account label; the credential reference selects the upstream login.

In the worker guest, request an explicit scope through its Agent API. The guest
uses its normal proxy and its own `/app/agent_token`. For this example, save the
following JSON as `service-request.json` and run:

```json
{"service":"mail","capability":"reader","account":"work",
 "credential":"mail-token","resources":["/messages/selected"]}
```

```sh
(
  agent_token=$(cat /app/agent_token) || exit
  printf 'Authorization: Bearer %s\n' "$agent_token" |
    curl --fail-with-body --header @- \
      -H 'Content-Type: application/json' --data-binary @service-request.json \
      http://_safeyolo.proxy.internal/gateway/request-access
)
```

The response is 202 with `x-safeyolo-approval-id`. An eligible reviewer receives
the canonical reference and can select `run`. No upstream request runs during
the decision. After approval, the worker reads `GET /gateway/services` using
its Agent API token. The worker uses the returned `authorized.mail.token` as
the gateway bearer on an explicit retry to the service host. This token is
scoped gateway access; the host resolves and injects the upstream credential.
The reviewer receives neither token nor credential.

Routing supplied by a service grant applies only to that grant's token after
the worker run and scope checks. It does not change the operator's shared host
routing or enable another agent's independently configured service token.

`resources` contains exact paths or supported path patterns. Query parameters
and request bodies are outside this bound. An exact path can fit an envelope
pattern; a requested pattern must equal an acknowledged envelope pattern.
Containment between different patterns is unsupported. One current delegation
must cover every requested path with the same service, capability, account and
credential. Ports and methods remain governed by network policy and capability
routes. Service authorization does not supply contract values or approve a
risky route. Unsupported fields and lifetime bounds are rejected.

Multiple issued authorizations for one service appear in that service's
`authorizations` list, with their tokens, approval IDs, resources and expiry.
An independent operator binding remains the default token when present.
Revoking or narrowing a delegation removes its service grants and preserves
independent operator authorization. Use `approvals delegation revoke` for
delegated access; `services revoke` removes the independently configured binding.
Stopping, replacing or changing the worker identity invalidates its grants.
Credential and service-definition checks also apply before use. These checks
stop future authorizations; an already admitted stream can finish. Proxy restart
preserves the recorded grant if its worker run and definitions remain current,
but rotates gateway tokens. The worker must read its current token again.

For a real two-guest service journey, stage
`tests/blackbox/fixtures/delegated-service-authorization.yaml` in the selected
disposable instance's configured service directory before proxy startup. Use the
same prepared Ubuntu/systrap instance, native binaries and authenticated reviewer
as the installed delegated workflow below. Select `--delegated-service` in place
of `--delegated`, retaining `--interfaces --real-helper` and the exact source
commit. This mode creates a unique synthetic credential in local storage,
checks attention, canonical decision, explicit retry, injected-origin digest,
resource/risk refusals and reviewer isolation, then removes the credential and
stops its owned guests, proxy and origins. It does not require 1Password.

## Delegate contract binding

On the host, configure the service and its contract template first. Service
access, network access, credential resolution and risky-route permissions remain
separate. The reviewer does not need any of that access. Replace the proposal's
`scopes` with the intended binding envelope. For example, a `tickets` service
with a `reader` capability and template `tickets.read.v1` can use:

```json
[{"type":"contract_binding","service":"tickets","capability":"reader",
  "template":"tickets.read.v1","bound_values":{"project":["alpha","beta"]},
  "grantable_operations":["read_ticket"]}]
```

Each field lists alternative exact values. Choices across fields can be
combined, and the reviewer can approve all listed operations together.
For a `string_list` field, use
nested lists, such as `"labels":[["urgent","assigned"],["backlog"]]`. The host
checks each choice against the template's binding type and each operation
against its enforced tiers and required values. Unsupported operations, values
and path bounds fail preview. Arbitrary value ranges and value patterns are
unsupported; enumerate the intended choices. A supported large choice list
remains usable after acknowledgment. Use the same preview, acknowledgment and
apply commands as for other delegations.

In the worker guest, save the intended request as `binding-request.json`:

```json
{"service":"tickets","capability":"reader","bindings":{"project":"alpha"},
 "grantable_operations":["read_ticket"]}
```

With the normal guest proxy and the worker's own Agent API token, submit it:

```sh
(
  agent_token=$(cat /app/agent_token) || exit
  printf 'Authorization: Bearer %s\n' "$agent_token" |
    curl --fail-with-body --header @- \
      -H 'Content-Type: application/json' --data-binary @binding-request.json \
      http://_safeyolo.proxy.internal/gateway/submit-binding
)
```

The host returns 202 and `x-safeyolo-approval-id`. If the worker omits
`grantable_operations`, the host selects all currently grantable operations,
as for ordinary operator binding requests. An explicit list must name supported
operations. The selected values and operations form one fixed approval option;
the reviewer cannot edit them. The reviewer selects `run` through the normal
read and resolve tools. The worker then refreshes its gateway token through
`GET /gateway/services` and explicitly retries the intended service request.
The host does not replay any upstream request during approval or recovery.
Request comparisons retain the contract owner's value semantics. A binding does
not approve a byte-for-byte payload or add constraints absent from its template.

For a supported two-guest demonstration, stage
`tests/blackbox/fixtures/delegated-contract-binding.yaml` in the disposable
instance's configured service directory before starting the selected proxy.
Run the maintained `installed_shared_approvals.py` driver with
`--interfaces --real-helper --delegated-binding` and the exact executable
source commit. Use the same prepared Ubuntu/systrap guests, authenticated
reviewer and current attention cutoff as the service-authorization journey.
The driver separately configures service access and a synthetic host credential,
then checks attention, canonical decision, explicit retry, injected-origin
digest, forbidden values and operations, reviewer isolation and revocation.
It removes its credential and stops the owned guests, proxy and origins.

The reviewer projection identifies the template, selected operation names and
value digests. Each eligible choice also identifies its `scope_index` and
`bound_value_choice_indices` in the acknowledged delegation revision. These
zero-based indices identify the operator's exact choices without exposing raw
contract values, which can contain secrets. They establish containment, not the
worker's intent. The operator can inspect the original values with
`approvals show ID --json` on the host. Guest prose remains untrusted evidence.

Derived bindings are additive. The gateway first tries the independent operator
binding, then current derived bindings through the same contract request checks.
A complete request must fit one binding, including its selected operations.
Changing or revoking a delegation removes only its derived bindings. Expiry,
worker stop or recreation, changed reviewer identity, and relevant service or
template definitions invalidate derived authority before future use. A reused
template name does not preserve an earlier definition's authority. Preview and
acknowledge again after a relevant definition changes. Proxy restart retains a
binding only while its recorded run, delegation and definitions remain current.
Independent operator bindings retain their ordinary replacement and removal
behavior.

## Reviewer workflow

The worker receives 428 for a blocked traffic request, or 202 for a service
access or binding request, with an `x-safeyolo-approval-id` header. The request is not held
for automatic replay. The existing Coord attention path
sends eligible reviewers a reference in their configured `NAME-agent` room.
It sends no secret evidence or permission in the message. Other room members
can see the reference; this does not let them read or decide the approval.

In the reviewer's normal native Coord MCP session:

1. Resolve attention through the existing attention tools.
2. Call `read_approval` with the supplied `approval_id`.
3. Inspect trusted facts and `choices`. Raw peer URLs, headers, bodies and
   credential values are omitted. Agent-supplied explanations are untrusted.
4. Call `resolve_approval` with `approval_id`, one offered `delegation`, its
   `option`, and `decision: approve`, `reject`, or `defer`.
5. Use `list_approvals` to reconcile after reconnect or unavailable attention.

Network, credential, service authorization, contract binding and room access decisions use
the offered `run` option. Gateway decisions
can use `run`, or `delegated_once` when the delegation permits it. Desktop
presentation uses its fixed `once` option and the finite source lifetime
described above. Routine
in-envelope decisions require no further human confirmation. The reviewer
cannot replace the destination, identity, fingerprint, service, payload or
policy fields. Direct reads and decisions each recheck authority.

The Agent API equivalents are `GET /approvals`, `GET /approvals/APPROVAL_ID`
and `POST /approvals/APPROVAL_ID/resolve`. A decision body contains only
`decision`, `delegation` and `option`. Use the normal guest proxy and the
reviewer's own Agent API token. Do not give guests an Admin API token or NATS
credentials. Where the native CLI is installed, `safeyolo helper list`,
`helper show ID`, and `helper approve|reject|defer ID --delegation NAME
--option ID` use the same endpoints. Helper output is JSON.

After approval, the worker retries its request. Refresh a gateway bearer through
`GET /gateway/services` after native policy publication. Rejection is terminal
for that approval and installs no deny rule. Deferral leaves it pending.
Equivalent pending operations share one material approval. Attention for the
same reviewer, run and permission is coalesced, including after a refusal.
A later traffic request can remain pending in the canonical list without
repeated notifications. A terminal ID cannot issue another permission.

Canonical approval views show equivalent request counts, first and latest request
times, and the last equivalent refusal. Equivalence follows the immutable
authority, including the requester and worker run. A different reason cannot
change that authority. A changed effect needs a separate approval. Rejection
remains terminal for its ID; a later request can still be inspected and decided.

Automatic approval notices share a durable limit of five per requester and
twenty per instance within sixty seconds. The limit covers Command Centre and
delegated reviewer notices across canonical approval types. Command Centre
claims each notice before opening a window. A reconnect, restart or lost reply
does not repeat that claim. Equivalent operator notices also coalesce within
sixty seconds; reviewer notices retain the run and permission coalescing above.
Suppressed requests stay in the pending list. Their attention status explains
the suppression. Open a listed request or use `approvals show`, `approve` or
`reject` to decide without waiting for another notice. The limit does not approve,
reject, expire or replay a request. Claimed or suppressed delivery metadata is
retained in the canonical record and audit. Typed action attempts also audit the
submitted reason's digest and byte count without retaining each changed reason.

## Receive a private approval result

The original requester receives terminal approval results through the existing
`wait_for_coord` tool. Keep one attention cursor. Process every returned object
before adopting `next_cursor`. An `approval_result` edge has `room_id: null`;
its object contains the canonical `approval_id`, `source` and `status`.
`wait_for_attention` followed by `read_attention` uses the same authorization.
The Agent API routes are `GET /api/coord/attention/wait` and
`GET /api/coord/attention/ATTENTION_ID/object`, with the requester's ordinary
Agent API bearer and transport identity. Guests never connect to NATS.

Native network, credential, service authorization, contract binding, risky
gateway route, room access, new collaboration and typed operator-action approvals use the canonical
approval store. Operator and delegated decisions share that store. Credential
expiry can expire a pending service or gateway request while its requester is
offline. New collaboration requests carry their fixed request deadline.
Denials have status `rejected`. This delivery path does not add an expiry to
requests that have no existing approval expiry.

The [policy lifecycle contract](policy-lifecycle.md) makes successful activation
the authority boundary.

Approval lists, reviewer views, decisions and route challenges use the
successfully activated policy. Saving a revocation or narrowing does not change
reviewer eligibility. A rejected update leaves the last working generation in
force. Successful activation changes eligibility at the existing authorization
checks, including rejection, deferral and typed operator actions. Deferral
leaves the request unchanged. A later response refusal does not undo a decision
already admitted by the owner.

Ordinary approval reads and authorization do not read or compile the saved
policy. A deliberate permission write still checks the document it will edit,
validates the candidate and retains a receipt. A document conflict or persistence
failure can prevent that write even when the reviewer remains eligible. Inspect
the canonical approval and `policy show` for the selected instance before
retrying. A committed receipt can recover an earlier decision; it does not
authorize current access or repeat an action. Explicit saved/active assessments
and adoption comparisons still read the selected document.

A result reports the approval decision. It does not establish current grant
activation or successful action execution. Read the canonical approval and
effective access before explicitly retrying an operation. Receiving, rereading
or recovering a result does not grant permission or replay the request.
For native approvals, the requester can read `GET /approvals/APPROVAL_ID`;
the host operator can use `approvals show ID`. Existing reviewer preparation
notices and operator recovery remain available.

The host retains result references in local JetStream for at most seven days.
The stream has a 4 MiB and 100,000-reference limit and refuses new publication
when full. Delivery receipts and permanent withholding markers remain in the
canonical approval owners; attention stores references only. A disconnected
requester can receive a decision made during its absence after ordinary broker,
proxy and requester restart, while its stable identity remains authorized and
the result is within retention. A recreated attention projection can recover
retained references from their canonical receipts. Duplicate references have
the same `attention_id`; consumers must treat repeats as harmless.

Private delivery uses the requester's existing own-approval read authority:
its name must still resolve unambiguously to the original durable `agent_id`.
It does not depend on room membership or renew a run-bound permission. SafeYOLO
checks recipient authority at admission and again after broker I/O, immediately
before disclosure. Observed identity revocation or replacement permanently
withholds outstanding references, even if the original identity is later
restored. The result's delivery deadline also permanently withholds expired
references. Reconnection, recreated delivery state and human-name reuse cannot
undo these markers. A newly created agent does not inherit an old agent's
canonical own-read authority. Shared rooms keep their existing retained-history
and revoke/regrant semantics.

Results contain no room messages, request explanations, credentials, desktop
URLs or unlock codes. They do not enter shared room history or ordinary result
logs. Broker outages and pressure can delay delivery; they do not stop policy
enforcement, canonical decisions and authorized reads, audit or traffic
recording. An unavailable attention read returns an error and no later cursor.
The delivery loop emits a content-free unavailable diagnostic. Native canonical
views report `result_delivery.status` as `pending`, `published` or
`withheld`; publication is not a requester receipt or a current broker-health check. After an unavailable result,
use canonical reads or operator recovery. No model wake or start is guaranteed.

## Change, revoke and recover

Inspect `approvals delegations --json` for revisions and issued access. For a
change, use the current revision as `expected_revision`, edit the proposal,
clear its acknowledgment and old `definition_revisions`, then preview again.
If a reciprocal delegation changes the relationship between reviewers and
beneficiaries, the old acknowledgment is stale. Preview and acknowledge the
updated proposal before applying it.
Changing a delegation conservatively removes its issued permissions.

For revocation, save `{"expected_revision":"CURRENT_REVISION"}` in
`revoke.json`, then run:

```sh
safeyolo --instance-dir PATH approvals delegation revoke local --file revoke.json --json
```

Revocation removes only that delegation's issued access. Independent operator
policy and other valid grants remain. The preview describes known residual
network permissions and the limits of its credential/service analysis.
Revocation and expiry apply to new authorizations, including later inspected
requests on the same client connection and new CONNECT admissions. An already
admitted opaque tunnel can continue. Revocation cannot reverse upstream writes
or recover disclosed data.
Desktop viewer streams are explicitly disconnected when the final valid
preview source ends, as described under desktop presentation.

A proxy restart retains issued run permissions only while the same worker run,
delegation, definitions and expiry remain valid. Gateway once grants use the
existing reservation, completion and release rules. They do not guarantee
exactly-once external effects after a crash or an ambiguous response.

If a decision response is lost, read the canonical approval before another
call. An approved decision remains approved after its access is consumed,
removed or expired. `grant_active` reports whether the issued permission still
exists and has current authority. Repeating the decision does not restore it.
Policy receipts recover a committed decision when its final database
status write was lost. An unconfirmed activation is reported explicitly;
inspect `policy show` and the canonical grant before repairing policy. No
held request or uncertain external write is replayed automatically.

If the reviewer is missing, busy, offline, lacks model access, or cannot obtain
evidence or attention, the worker stays blocked. The operator can still use
`approvals list`, `approvals show`, `approvals explain`, `approvals approve` and
`approvals reject`, including the offered run option. The native interactive
view is `safeyolo --instance-dir PATH inspect --agent WORKER`. Use `pending`,
`approval APPROVAL_ID`, `explain APPROVAL_ID --option run`, or `review` there.
The inspect session and Command Centre use the same host resolver. Direct
policy controls remain operator-only.

For a live client check, use the installed runner's existing
`--interfaces --wait-for-operator --operator-timeout 600 --reconcile-seconds 180`
mode without `--real-helper`. This mode requires both owned guests and the
proxy to be running, with the same test preparation as the workflow below.
Use the native inspect session and an operator-owned Command Centre connection
to that exact instance. Disconnect and reconnect each client while the request
is pending. Check that the same canonical approval returns. Select an offered
option in one client. Check the terminal result from the other client and the
worker's retry at the owned origin. The runner's later `client_reconciliation`
message identifies the canonical outcome and keeps the instance live for the
selected observation window. Record the actual client observations; the
window alone does not establish a client result. Use the normal Command Centre
connection setup in [installation](installation.md), and keep the operator
credential on the operator's host.

To exercise the remaining delegated client choices without a model, use
`--delegated-clients`. Use the same marked Ubuntu/systrap instance, with its
proxy, both guests and isolated Coord already running. Both guests need the
existing Python request preparation. The host needs the existing `tomlkit`
dependency. Stage the `delegated-fixture` service before proxy start as described
below. The reviewer must have receive access to `helper-agent`. Connect Command
Centre to that exact instance through its supported authenticated connection.
Keep its operator credential outside the guests.
Use a Command Centre build that includes the canonical option picker in
`command-centre/macos/Sources/UI.swift` and the selected-option request in
`Models.swift`. The retained Commander at `cb587fcc` has neither feature.
Its network default-approval result remains valid, but that executable cannot
perform these lifetime and gateway choices. Build the current client through
`command-centre/macos/build-app.sh` on the supported Mac build route. Do not
replace a requested run option with that older client's persistent default.

From the prepared driver checkout, set `ROOT` to that disposable installation
and `NATIVE_COMMIT` to its verified full native source commit. The driver source
and native source can differ only when that reuse has been assessed. Run:

```sh
timeout 720s python3 tests/blackbox/installed_shared_approvals.py \
  --config-dir "$ROOT" --transport-cli "$ROOT/bin/safeyolo" \
  --native-cli "$ROOT/bin/safeyolo" --native-proxy "$ROOT/bin/safeyolo-proxy" \
  --commit "$NATIVE_COMMIT" --worker worker --helper helper \
  --delegated-clients --operator-timeout 180 --reconcile-seconds 30
```

The driver stops only this disposable instance's Coord before making requests.
It records failed delegated delivery, the still-pending canonical approval,
authorized reviewer lookup/list results and unchanged origin hits. It does not
start a model. When each `client_pending` record appears, check its exact
approval ID and effect in Command Centre. Select these offered options, then
select Allow. Leave other cards and the later consumed-once request pending:

| Request | Option | Effect to check |
|---|---|---|
| Network | `run` | Only this worker run, destination, selected port and request action. |
| Credential | `run` | Only this worker run and the exact fingerprint at the destination; all ports, methods and paths at that host. Persistent per-agent credential policy stays unchanged. |
| Gateway | `delegated_once` | One route grant for the exact method/path and current worker run, with the existing service and contract checks. The grant does not bind a payload. |

These are explicit operator decisions on requests that have eligible delegated
reviewers. The operator uses its own authority; these decisions are not
attributed to the unavailable reviewer. Record the actual app connection,
displayed ID/effect, selected option and action separately. A driver result
alone cannot establish that a GUI action occurred.

The driver emits `client_decision` with the canonical result, then
`client_retry` with the selected origin effect and the raw self-decision,
reviewer, wrong-port and gateway-consumption refusals. The first request and
failed attention do not reach the origin. Each explicit retry adds one selected
origin hit. A wrong lifetime or missing failed-delivery result fails the run.
The final 30-second window permits client readback before cleanup. This check
does not replace the retained network reconnect or real model results.
The driver restores the original policy and stops both guests, proxy and
origins. After an outer timeout, the operator must separately stop both owned
guests and the proxy, verify stopped state and absent readiness/listeners, and
restore the saved policy through the existing fixture cleanup procedure.

## Exercise the real reviewer workflow

The maintained `tests/blackbox/installed_shared_approvals.py` runner has a
`--delegated` mode for an owned disposable Linux instance. It requires the
selected native proxy and two real guests to be running. The reviewer must
already have its normal Codex login, saved model configuration and current
native Coord MCP adapter. The reviewer guest must run, but its coding session
must be stopped, exited or failed. The runner starts its own foreground coding
session and refuses to replace an existing live session. No model choice or
new login is required by this feature.

Before starting that disposable proxy, read `gateway_services_dir` from the
selected installed `ROOT/config.toml`. Resolve a relative value against `ROOT`;
keep an absolute value unchanged. Install
`tests/blackbox/fixtures/delegated-approval-service.yaml` in that directory as
`delegated-fixture.yaml`. For example, `gateway_services_dir = "data/services"`
uses `ROOT/data/services/delegated-fixture.yaml`. Check that the authenticated
service catalogue lists `delegated-fixture` before running the consumer.
Use the existing Coord server and grant
the reviewer receive access to its `helper-agent` room. Use different room and
agent names together if the reviewer is not named `helper`. Keep the instance's
normal model-route policy. The runner checks source/profile identity and the
disposable marker used by the existing platform probes.

From the selected source checkout, run:

```sh
.venv/bin/python tests/blackbox/installed_shared_approvals.py \
  --config-dir "$ROOT" --transport-cli "$ROOT/bin/safeyolo" \
  --native-cli "$ROOT/bin/safeyolo" --native-proxy "$ROOT/bin/safeyolo-proxy" \
  --commit "$(git rev-parse HEAD)" --worker worker --helper helper \
  --interfaces --real-helper --delegated
```

This mode configures three typed delegations, starts a reviewer coding session
in its supported attention wait, and exercises network, synthetic credential and
gateway-once decisions. It checks canonical decisions and independently
observes origin requests. It also checks the reviewer and a second port remain
blocked. Model events stay in private files under the instance's logs. The
runner restores its saved policy and stops both owned guests, origins and
proxy, including on failure. A failed or unavailable run is unproved. Separate
race, lifecycle, failure-recovery and client checks are still required.

To check lifecycle without a model session, use the same marked Ubuntu/systrap
instance with both guests, the proxy and its existing isolated Coord running.
Both guests need the existing test preparation. The worker must have a
configured workspace. The runner uses
the supported stop/start commands and keeps the same worker home for the
same-name replacement. Use the prepared source checkout and its matching native
installation:

```sh
.venv/bin/python tests/blackbox/installed_shared_approvals.py \
  --config-dir "$ROOT" --transport-cli "$ROOT/bin/safeyolo" \
  --native-cli "$ROOT/bin/safeyolo" --native-proxy "$ROOT/bin/safeyolo-proxy" \
  --commit "$(git rev-parse HEAD)" --worker worker --helper helper \
  --delegated-lifecycle
```

This mode uses real guest API calls for reviewer decisions. It prevents the
final canonical database update after a policy commit, kills the verified owned
proxy, then starts the proxy through the native CLI. It checks that recovery
preserves the same permission and expiry without replaying the held request.
It checks that worker
stop/start, stale launch context and same-name replacement cannot inherit that
permission. It also checks that a configured reviewer can decide after its own
restart. At the stale-context step, a new native shell may refuse to select the
current sandbox before HTTP runs. The runner accepts only the specific
unavailable-sandbox diagnosis or an HTTP 403/428. In either case, the origin must
remain unchanged and the same old approval must show an inactive grant. The
result records the actual outcome, native exit and output, approval and run
IDs, origin counts and grant readback. The runner restores the launch context
in `finally`. A later canonical read, decision and origin retry check the restored
route. Unrelated transport failures and timeouts still fail.
The runner also flushes the stale attempt to standard output after restoring
the context, including when the attempt fails. It emits the completed
reviewer-restart observation before the next lifecycle operation. The remainder
selection also emits its ordinary setup grant before worker turnover. These
partial records preserve actual operands if a later check fails. They do not
claim that the remaining checks or cleanup passed.
Snapshot phases record operands before their assertions and make no passing
claim. Completed lifecycle checks set `phase_passed=true`. The runner emits
their result before cleanup. Only the final result after
successful cleanup contains `owned_guests_proxy_and_origins_stopped=true`.

If a prior run already reached the proxy crash and worker restart but stopped
at the stale-context observer, retain that result. To run only the remaining
checks, use the same prerequisites and command with
`--delegated-lifecycle --delegated-lifecycle-remainder`. The remaining checks
create one ordinary grant and turn over the worker to establish an inactive old
grant, then check stale context, reviewer restart and same-name replacement.
They do not repeat the proxy crash or run a model. The result identifies this
selection and makes no crash-recovery claim for that invocation. Keep the driver
source commit separate from `--commit`, which checks the native binary commit.
Retained results keep their actual source and platform attribution; this
continuation does not supply missing operands from an earlier run.

If only the crash/recovery relationship is missing, select
`--delegated-lifecycle --delegated-lifecycle-crash-only`. Use the same lifecycle
prerequisites. From the prepared driver checkout, set `ROOT` and
`NATIVE_COMMIT` to the verified native installation, then run:

```sh
timeout 600s python3 tests/blackbox/installed_shared_approvals.py \
  --config-dir "$ROOT" --transport-cli "$ROOT/bin/safeyolo" \
  --native-cli "$ROOT/bin/safeyolo" --native-proxy "$ROOT/bin/safeyolo-proxy" \
  --commit "$NATIVE_COMMIT" --worker worker --helper helper \
  --delegated-lifecycle --delegated-lifecycle-crash-only
```

This selection uses the existing canonical-write failure and owned proxy crash.
It emits `proxy_crash_before` with the approval, saved policy receipt, typed
network grant and origin snapshots. After restart, `proxy_crash_recovered`
records the same operands and the new proxy process identity before comparison.
The approval ID, issued result, effective receipt and grant must stay the same.
No origin request may occur before the explicit retry. `proxy_crash_retry`
records that retry's response and the one selected origin request. These raw
records are flushed before later assertions or cleanup. The final result has
`lifecycle_selection=crash_only`. It does not perform worker/reviewer turnover,
same-name replacement or a model exchange. Retain the independently observed
remainder instead of repeating it to obtain a full-run summary.

All lifecycle selections restore the original policy and stop both owned guests, proxy
and origins. Keep the instance's isolated Coord configuration when restarting;
do not use another instance's default ports. This mode does not establish a
model exchange or a Command Centre reconnect result.
