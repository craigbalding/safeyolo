# Mattermost Coord adapter

The optional Mattermost adapter projects selected Coord rooms to one operator.
Coord remains authoritative. Mattermost is neither a coordination backend nor
a coord principal, and message text, usernames, thread IDs, and button labels
are never trust evidence.

The adapter uses Mattermost REST API v4 with a dedicated non-admin [bot
account and bot access
token](https://developers.mattermost.com/integrate/reference/bot-accounts/).
Routine messages need only outbound post creation and bounded channel polling.
Optional operator buttons use Mattermost's supported legacy [interactive
message attachments](https://developers.mattermost.com/integrate/plugins/interactive-messages/),
which remain compatible with Mattermost 11.9.x and the stock Android client.
No Mattermost plugin or PikaPods-specific feature is required.

Use the CLI installed with your [instance](installation.md#install-and-start).
Run the adapter as the host account that owns that instance. The bundle's
`bin/safeyolo` supplies the adapter; no Python package, guest helper or additional
Mattermost executable is required.

## Android notifications for operator requests

Add `notification_agent_id` to an existing `[[rooms]]` mapping to enable
notifications from one Coord agent in that room. For Backlog, use Sylab's
canonical `sender_agent_id` from `safeyolo coord history backlog --json`.
Use the ID in the envelope of a known Sylab message.

```toml
notification_agent_id = "ag-32_LOWERCASE_HEX_CHARACTERS"
```

Restart the adapter with the existing state file. Have Sylab send the exact
[operator-request schema](#fixed-operator-request-schema) as `text/plain`.
Use `question` for questions that need an answer, `decision` with `approve` in
`allowed_actions` for approval requests, and `high-priority` for escalations.
Use ordinary Coord messages or `status` for routine health checks.

The adapter resolves the configured Mattermost operator's current username and
adds its own mention to qualifying posts. Notification permission is independent
of button permission. To enable approval buttons, configure the existing action
listener and include Sylab in `trusted_action_agent_ids`. On the first sync of
a backfill mapping with notifications enabled, the adapter records the current
Coord cursor and projects messages through that cursor silently.

In the Mattermost Android app, leave Backlog unmuted and set its mobile
notifications to mentions only. Enable Mattermost notifications in Android.
Mobile push delivery follows the server and app notification settings.

## Projection and trust

Routine or unrecognized messages put the useful body first and one quiet
`Canonical provenance` footer last. The footer keeps the exact canonical agent
and message IDs in copyable code spans and, when present, the canonical public
attention mode (`none`, `room`, or `targeted`). It never exposes recipient
identities or membership counts. Only that final footer is trusted; sender text
cannot create its divider or marker. An exact leading protocol `ACCEPTED` is
displayed as `TASK ACCEPTED` in Mattermost only. The canonical coord message is
unchanged, and the adapter does not infer workflow state.

The body sanitizer preserves paragraphs, headings, lists, emphasis, inline and
fenced code, and ordinary HTTPS links. It applies this fixed safety matrix:

| Sender input | Routine projection |
|---|---|
| `@user`, `@channel`, `@all`, `@here`, or group mentions | full-width, non-notifying `＠` text |
| `~channel` | full-width, non-linking `～` text |
| Markdown image | a normal HTTPS text link labelled `image:` |
| non-HTTPS or Mattermost `mmaction://` link | visible `[blocked link]` text |
| controls or Unicode ordering controls | visible `\uXXXX` text |
| horizontal rule or provenance-like sender text | inert sender text, distinct from the final footer |
| oversized body | bounded complete text, balanced code delimiters, and a SHA-256 truncation marker |

Routine post creation uses Mattermost's `silent=true` mode, so it does not
increment mentions/unreads or send push, desktop, or email notifications. An
exact empty legacy-attachment property prevents automatic link/image previews
without registering an action. Arbitrary Markdown therefore cannot create a
button or callback: only the exact semantic schema below can produce a
non-empty attachment with an action integration.

A semantic attachment is rendered when all of the following match:

- the transport-derived envelope says `sender_kind=agent`;
- `sender_agent_id` exactly matches an ID in
  `trusted_action_agent_ids`, or the room's `notification_agent_id` for a
  question, approval request, or high-priority message;
- `content_type` is exactly `text/plain`; and
- the whole body is the exact fixed
  `safeyolo.coord.operator-request/v1` JSON schema described below.

Copied JSON, Markdown, prose that resembles a request, an untrusted agent, an
unknown field, duplicate JSON key, invalid kind/action pair, or malformed value
falls back to an inert routine projection with no button. The adapter does not
infer intent from prose.

Buttons on projected Coord requests append one structured canonical Coord
operator message. The coordinator or workflow consuming Coord decides what that
action means. These buttons do not directly approve, publish, open an issue, or
execute another workflow. Expiry warning buttons renew access directly through
the host, as described in [Operator-owned setup](#operator-owned-setup).

### Channel conversation and threaded replies

The configured human can send a new top-level text post in a mapped channel.
The adapter appends it once to the mapped room as a canonical operator message.
No earlier Coord message or Mattermost thread is needed. Agent replies use the
existing projection path and create new posts in the same channel.

The body uses the existing `safeyolo.coord.mattermost.operator/v1` JSON envelope.
A top-level post has `kind="message"`, `action=null`, and the original `text`.
Its `correlation` contains `mattermost_post_id`, `mattermost_channel_id`, and
`mattermost_root_post_id=""`. It has no `coord_msg_id`. Text such as
`!safeyolo approve` remains conversation because the post has no action target.

Replies to a known projected thread retain their real `coord_msg_id` and use
`kind="reply"` or the existing typed `!safeyolo ACTION` form. Interactive
callbacks retain their capability and projection checks. Unknown threads,
malformed roots or bodies, edited or deleted posts, and posts from another
human or channel do not become canonical operator messages. The adapter
revalidates the configured human before each canonical append and does not
project its own inbound messages back into Mattermost.

This update needs no configuration, token, mapping, state path, or tunnel
change. Stop and start the adapter with its existing command and state, as
described in [Validate, run, stop, and restart](#validate-run-stop-and-restart).

### Fixed operator-request schema

The body has exactly these keys:

```json
{
  "schema": "safeyolo.coord.operator-request/v1",
  "kind": "decision",
  "title": "Release candidate ready",
  "summary": "The reviewed tree is ready for live acceptance.",
  "reference": "PR #450",
  "details": ["CI passed", "Lens READY"],
  "allowed_actions": ["approve", "reject", "revise"]
}
```

Send it as declared `text/plain`, not Markdown. This is a deliberately closed
schema, not a generic card or forms framework:

| Kind | Allowed button vocabulary |
|---|---|
| `status`, `question`, `high-priority` | none |
| `decision` | `acknowledge`, `approve`, `reject`, `defer`, `revise` |
| `factory-proposal` | `open-issue`, `revise`, `defer`, `reject` |
| `dispatch-publication` | `publish`, `revise`, `defer` |

The current complete vocabulary is `acknowledge`, `approve`, `reject`,
`defer`, `revise`, `publish`, and `open-issue`. Free-form input remains an
ordinary Mattermost channel message or thread reply.

### Interactive callback boundary

Each actionable Coord projection gets one random opaque capability. Only its
SHA-256 digest and correlations are stored locally; the raw capability exists
only in Mattermost's server-confidential action context and the callback.
Before a click becomes a coord append, the adapter
validates the exact configured human user, channel, post/root, durable coord
projection, adapter identity, projection key, permitted action, capability,
expiry, and one-shot state. It revalidates that the configured Mattermost
operator is still an active human immediately before consuming the capability.

For projected Coord actions, the durable state changes from `issued` to `pending`
before the coord append and to `used` only after a canonical coord message ID is
returned. A replay is rejected. If append success is uncertain, the capability stays `pending` and
is never retried automatically, so a crash cannot duplicate a trusted operator
message. Ordinary room projection and thread replies continue. Inspect the
canonical coord room before manually recovering an uncertain action.

After success the operator gets ephemeral feedback and the bot best-effort
patches its post to remove the buttons. A patch failure cannot undo or repeat
the accepted coord action.

The callback HTTP server is intentionally narrow: one POST path and one GET
health path, loopback bind only, HTTPS public-base canonicalization, fixed
header/body limits, a whole-request timeout, duplicate-header rejection,
bounded concurrency, sanitized failures, and clean bind/shutdown/restart
lifecycle. Listener or tunnel failure is isolated from ordinary projection and
replies; new posts simply contain no interactive buttons. The adapter does not
start or supervise a tunnel.
Incomplete or malformed wire requests return HTTP 400. Processing timeouts
return HTTP 503; any pending action still requires reconciliation.

## Operator-owned setup

On a fresh or self-hosted Mattermost deployment, a Mattermost System Admin may
first need to enable **System Console > Integrations > Bot Accounts > Enable
Bot Account Creation**. Create a dedicated SafeYOLO bot, add it directly as a
normal member of every mapped channel, and do not grant it System Admin.

Keep these operator-owned files outside the repository:

1. `~/.safeyolo/mattermost-bot-token`, mode `0600`, containing only the bot
   token.
2. `~/.safeyolo/coord-mattermost.toml`, containing the adapter configuration.

Use an unused state filename for the first setup. Changing
the action configuration also requires a fresh state path because that
configuration is part of the adapter's durable identity:

```toml
version = 1
server_url = "https://YOUR-MATTERMOST-ORIGIN"
bot_token_file = "~/.safeyolo/mattermost-bot-token"
bot_user_id = "26_CHARACTER_MATTERMOST_BOT_USER_ID"
operator_user_id = "26_CHARACTER_MATTERMOST_OPERATOR_USER_ID"
state_file = "~/.safeyolo/data/coord-mattermost-actions.sqlite3"
poll_interval_seconds = 2.0

action_listener_host = "127.0.0.1"
action_listener_port = 8765
public_callback_base_url = "https://YOUR-NODE.YOUR-TAILNET.ts.net/safeyolo"
action_capability_ttl_seconds = 86400
trusted_action_agent_ids = ["ag-32_LOWERCASE_HEX_CHARACTERS"]

[[rooms]]
coord_room = "ROOM_NAME"
channel_id = "26_CHARACTER_MATTERMOST_CHANNEL_ID"
backfill = false
```

To receive warnings for expiring SafeYOLO access, set
`expiry_warning_room = "ROOM_NAME"` in the top-level adapter configuration.
Select one of the mapped rooms whose Mattermost channel should receive the
warnings. Optional `expiry_warning_lead_seconds` and
`expiry_warning_extend_seconds` default to 300 and 3600. The running adapter
reads the host’s effective expiry for eligible grants, previews and
test-context declarations. Warnings can arrive while Watch and Command
Centre are closed.

When the action listener is running, an eligible warning offers **Extend**
with the amount of time shown on the button. The adapter verifies the
configured Mattermost operator and the host checks the active item and
reviewed revision. If the current delegation bounds or test-context TTL limit allow a smaller
extension, the button shows that smaller amount. Session-bound items without a
deadline offer no extension. Consumed one-time grants cannot be renewed.
The host renews the exact item directly through its existing authorization,
revision and audit checks; the click does not append a Coord request. The post
and callback feedback show the effective expiry and any audit-write warning.
If the warning is stale, the callback reports the current state without
repeating the extension. Warnings omit preview unlock codes and test-context
header values.

Use the exact HTTPS Mattermost origin and exact IDs returned by the server.
Read the designated coordinator's `sender_agent_id` from its canonical message
envelope with the installed CLI's `coord history ROOM_NAME`. Do not copy
an ID from message text. Every Coord room and channel may appear only once.
The local Coord operator must already have `send,receive` on each room.
Coord and its NATS server must be running for this instance; start them with
the installed CLI's `coord start` command if needed.

Without `--config`, the adapter reads `coord-mattermost.toml` beside the selected
instance configuration. Relative token and state paths resolve against
the adapter TOML file's directory. `~/` paths resolve against the host account's
home directory. The explicit commands below select the example instance and
adapter configuration.

`public_callback_base_url` may contain a safe path prefix. The final callback
above is
`https://YOUR-NODE.YOUR-TAILNET.ts.net/safeyolo/mattermost/actions`; the local
health path is `/safeyolo/mattermost/healthz`. The listener host must be a
literal loopback IP. The public URL must be HTTPS and cannot contain
credentials, query, fragment, percent encoding, or ambiguous path segments.

There is no new operator-managed signing or callback secret. The existing bot
token stays in its `0600` file. Per-projection capabilities are generated by
the adapter, stored only as digests, expire after the configured TTL, and are
never logged.

The adapter creates the state file and sibling `.lock` lease file with mode
`0600`. Do not pre-create, edit, or replace them. Configuration drift fails
closed. Stop the old process and use another empty state path for an intentional
server/operator/room/action remapping.

### Generic HTTPS ingress

Run any operator-owned HTTPS reverse proxy that preserves the path and forwards
only to `http://127.0.0.1:8765`. Its public origin/path must exactly equal
`public_callback_base_url`. Keep the adapter bound to loopback; do not expose
its port directly. Tunnel and certificate lifecycle belong to that external
proxy or host supervisor, not SafeYOLO core.

### Tailscale Funnel recipe

Current Tailscale Funnel accepts an HTTP loopback target and terminates public
HTTPS. On the same host as the adapter:

```sh
sudo tailscale funnel --bg --https=443 http://127.0.0.1:8765
sudo tailscale funnel status --json
```

Set `public_callback_base_url` to that node's stable `https://…ts.net` URL plus
the optional prefix shown in the config. Funnel forwards the original request
path, so do not use `--set-path` for this recipe. Funnel requires MagicDNS,
tailnet HTTPS, and the Funnel node attribute; public ports are limited to 443,
8443, and 10000. See the current [Tailscale Funnel command
reference](https://tailscale.com/docs/reference/tailscale-cli/funnel).

To disable this exact Funnel listener:

```sh
sudo tailscale funnel --https=443 off
```

The `--bg` configuration survives adapter restarts. A missing or unhealthy
Funnel does not stop routine Mattermost projection, but buttons already posted
cannot reach the loopback listener until ingress is restored.

## Validate, run, stop, and restart

On the host, use the account that owns the initialized instance at
`$HOME/.safeyolo`. Its Coord runtime must be running and the bot must
belong to every mapped channel. Keep configured proxy and Certificate Authority
(CA) environment settings, including `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and
`NODE_EXTRA_CA_CERTS`. Validate credentials, identities, Coord grants, strict
configuration, private state and the callback socket:

```sh
chmod 600 "$HOME/.safeyolo/mattermost-bot-token"
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" \
  coord mattermost check --config "$HOME/.safeyolo/coord-mattermost.toml"
```

`check` briefly binds and releases the configured loopback port. It cannot
prove the independently operated public tunnel. A successful check prints
`Mattermost adapter configuration is valid.` Start the foreground daemon
under the operator's normal host supervisor:

```sh
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" \
  coord mattermost run --config "$HOME/.safeyolo/coord-mattermost.toml"
```

Status checks for the example prefix are:

```sh
curl -fsS http://127.0.0.1:8765/safeyolo/mattermost/healthz
sudo tailscale funnel status --json
```

The HTTP 200 response means the callback listener can answer a health request.
Read `synchronization.status` separately for Mattermost delivery:
`connected` means all mapped rooms completed synchronization, `retrying` means
verification or delivery is temporarily unavailable, `degraded` means some safe
traffic can continue, and `blocked` means the affected mappings need operator
attention. `listener` reports callback listener health independently.

The response includes each room's last successful synchronization time in Unix
milliseconds, last sanitized error category, next retry time and delay, and
backlog age. Backlog age measures time since the last completed synchronization
(or startup before the first success), rather than a count of remote unread
posts. Identity verification has its own status. Pending outward projections,
inbound appends and action appends have separate reconciliation counts. A pending
action can make synchronization degraded while independent traffic continues.
Health exposes no credentials or capabilities.

To check channel conversation, use the configured human's Mattermost account to
send a new top-level post in a mapped channel. On the host, replace `ROOM_NAME`
with that channel's configured Coord room and read its canonical history:

```sh
"$HOME/.safeyolo/bin/safeyolo" --instance-dir "$HOME/.safeyolo" \
  coord history ROOM_NAME
```

The post must appear once with `sender_kind=operator`, its exact text, and its
Mattermost post and channel IDs. A top-level post has no `coord_msg_id`. An
agent's reply must appear as a readable new post in the same Mattermost channel.
A successful configuration or health check does not establish this exchange.

To stop,
press Ctrl-C in the foreground terminal or have the host supervisor send SIGTERM
to its owned adapter process. Wait for that process to exit before restarting
with the same command and state file. Stop closes the listener and releases
the state lease. Only one process may own a state file or callback port.
Stopping the adapter does not stop the independently operated HTTPS ingress,
Coord, NATS or the proxy.

`safeyolo coord mattermost run --once` remains available for a bounded
projection/reply diagnostic. It intentionally does not expose a callback
listener or issue buttons; do not use it to consume an intended interactive
acceptance request.
Both `check` and `run --once` fail on unavailable dependencies without entering
the foreground retry loop.

## Delivery and failure semantics

SQLite suppresses inbound replay across retries/restarts and marks outbound
projection pending before calling Mattermost. Each post carries a deterministic
correlation property. After an interrupted post request, the adapter reconciles
one visible match and refuses an automatic retry if the remote outcome cannot
be established. An uncertain free-text Coord append or button append stays
pending and is never replayed automatically. Independent traffic continues
where its identity, permissions and delivery state can be verified.

Normal foreground `run` stays alive when startup verification or a later read
fails because of HTTP 408, HTTP 429, HTTP 5xx, connection failure, timeout or
disconnect. The adapter uses exponential backoff with jitter, capped at 30
seconds, and honors a longer valid `Retry-After` delay. A successful recovery
resets the backoff. The callback listener continues to answer health requests
during downtime. SIGINT and SIGTERM interrupt work or backoff and release the
listener and state lease.

The adapter must successfully revalidate the human operator before accepting
inbound replies or consuming a button capability. Cached authorization never
substitutes for unavailable verification. A confirmed invalid identity exits
the daemon. A confirmed mapping, permission or protocol fault blocks that
mapping until the operator repairs the cause and restarts the adapter. An
ordinary mapping outage or ambiguous projection does not stop other safe
mappings. State or configuration failures remain fail-closed.

Catch-up reads complete channel pages through the saved creation-time boundary,
including all posts with the same timestamp. If reads fail or the channel head
changes during paging, the cursor stays unchanged and the interval is retried.
The cursor advances only after the complete interval is processed. The existing
ledger suppresses previously handled replies on overlapping polls and restart;
edited, deleted, unmapped and wrongly attributed replies remain ineligible.

The host supervisor owns starting the foreground process, collecting its bounded
state-transition diagnostics, and restarting it after a process or confirmed
configuration/security failure. It must distinguish listener availability from
synchronization status and alert on persistent outages or reconciliation
blockers. Routine network downtime recovers within the existing process.
Restarting does not resolve an unknown delivery outcome.

Authentication, identity, mapping, malformed response, and ambiguous
correlation errors are sanitized. The bot token and action capabilities never
appear in URLs, command lines, repository files, state rows, health responses,
or logs.

If an append reports an unknown outcome, inspect the mapped room's canonical
history for the exact Mattermost post and any actual thread or action
correlations before deciding whether a separate operator send is needed. A
top-level message has no original Coord target. Do
not repeat a button click or reset a cursor to force a retry. A pending button
remains unavailable while routine projection and replies continue. A pending
free-text append remains visible as a reconciliation blocker and is not replayed
on recovery or restart. Later independent replies and projections may continue.

For an uncertain outward post, inspect the mapped Mattermost channel for its
deterministic projection correlation. On recovery or restart the adapter accepts one exact
matching post; no match or multiple matches require operator reconciliation.
Preserve the state database, adjacent SQLite write-ahead log (WAL) files and
lease file. Do not delete or edit pending records to claim success. If an
operator deliberately replaces a stopped mapping after reconciling its pending
effects, use a fresh state path with `backfill = false` to skip existing room
history and establish a new channel baseline. Preserve the previous store.

The client-contract tests in
`tests/proxy_contracts/test_native_mattermost.py` exercise installed commands, a controlled HTTPS Mattermost server and real NATS. They cover
exchange, authority, hostile text, expiry/replay, publication counts, uncertain
outcomes and owned stop/restart. Rust units cover private state, WAL, leases,
replacement guards and rendering. These checks establish the selected client
contract; live-account/mobile deployment acceptance is outside that scope.
