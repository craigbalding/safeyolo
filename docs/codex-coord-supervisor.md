# Supervised factory workers

The `@codex-coord`, `@pi-coord` and `@claude-coord` host setups run factory roles under the same
`safeyolo-coord supervise` command. The ordinary `@codex`, `@pi` and `@claude` setups stay
interactive and have no supervisor. A role's factory TOML selects its harness;
that choice does not create another queue or state machine.

Use the installed SafeYOLO and its matching Linux guest Coord executable.
Set up the worker's own login before enabling supervision, as described in
[factory setup](factories.md#fresh-setup-check-approve-and-run).

For a Factory, use the [Factory preparation](factories.md#fresh-setup-check-approve-and-run); it provisions these declared inputs. For a standalone supervised worker, configure its agent through the host commands, then create a room and grant access:

```bash
safeyolo --instance-dir INSTANCE coord start
safeyolo --instance-dir INSTANCE coord room create backlog
safeyolo --instance-dir INSTANCE coord grant backlog relay
safeyolo --instance-dir INSTANCE coord grant backlog worker
```

Room grants use the configured agent identities. The guest client uses the
Agent API and its own token; it receives no NATS or operator credentials.
Old-product rooms and checkpoints are not converted. These commands prepare
new state and do not switch an existing running factory.

Before the first supervised start, use a fresh agent identity or fresh room
memberships that have never received targeted attention in any configured
room. Migration of an existing Coord identity with retained attention is
unsupported. Retained room messages and the identity-wide attention feed are
separate. Clearing room messages does not reset attention.

Configure the rooms that the worker must receive from and the agent names that
the operator designated as coordinators. Run from a trusted SafeYOLO checkout
outside the worker's writable shares. Stop the worker before applying setup:

The first start below confirms the fresh identity or membership and creates
the initial cursor-zero checkpoint. Put `--confirm-fresh-identity` first among
the launch arguments. Put any harness options after it.

```bash
safeyolo agent stop worker
SAFEYOLO_CODEX_COORD_ROOMS=backlog \
SAFEYOLO_CODEX_COORDINATORS=relay \
  safeyolo agent configure worker --host-script "$PWD/contrib/codex-coord-host-setup.sh"
safeyolo agent start worker -- --confirm-fresh-identity
```

Without confirmation, a missing checkpoint causes refusal before supervisor
Coord calls, model work or checkpoint creation. A refused start leaves no
checkpoint, so retry still requires confirmation.

After supervised activation, send the first targeted task. Keep confirmation
out of saved harness arguments: use it only for that first launch. For a
normal restart with a valid checkpoint, run `safeyolo agent start worker`
without confirmation. Setup reapplication retains the checkpoint. If an
established worker loses its checkpoint, do not confirm it as fresh; preserve
its work and inspect retained attention and history. There is no cursor
migration or automatic start-from-now operation.

Each supervised setup uses its normal harness setup first and preserves that
agent's own subscription login, SafeYOLO instructions, proxy, and TLS
environment. Codex and Claude use the bundled Coord MCP adapter. Pi uses a small `send` and `read_room` extension. Supervised setups import no host credentials.
Standalone supervised setup runs the common dispatcher in the guest. Factory
setup runs that dispatcher under the existing host launch owner. The harness
still runs bounded JSON-mode turns inside its guest, with the same agent-local
authentication and Linux descendant cleanup. The host launch owner restarts a
killed dispatcher from its protected checkpoint, after cleaning the prior guest
invocation. Source installation alone does not restart an existing Factory.

## Turn contract

The supervisor waits directly on the identity-wide Coord attention feed. It
resolves the complete returned page before exposing its `next_cursor`, applies
the configured room, sender, message-type, brief, and handoff checks, and
atomically checkpoints the result. Empty, brief-only, and irrelevant pages
re-arm the wait without launching a harness.

Private `approval_result` and `approval_review` references have no room ID.
The supervisor checkpoints them in `approval_notifications` and includes them
in the next coding turn, alongside any messages and native Work actions.
These notifications use the same 16-object capacity and replay protection.
An interrupted turn retains them. A completed turn consumes them as information;
it does not decide an approval or retry the original request. The worker must
read the canonical approval and effective access before a decision or retry.
The approval owner continues to authorize each read and decision. No room
membership or protocol terminal response is required for a private reference.

The configured `page_limit` is an upper bound (default 16). Each wait requests
at most the free slots in the 16-object in-flight checkpoint. If the checkpoint
is full, the supervisor continues the retained work before receiving another
page. The turn can recover missing downstream information from canonical room
history; that history read does not advance the attention cursor. Unconsumed
attention remains available after the turn frees space. A completed turn that
consumes informational objects counts as progress while remaining tasks are
suspended on unanswered handoffs and there is no unresolved send or prior
uncertainty. Informational consumption and empty waits do not clear uncertainty;
canonical progress or terminal recovery can resolve it. If the turn makes no
progress, the existing uncertainty and failure backoff apply.

An actionable page launches the selected harness and creates one session.
Later actionable pages resume that exact session while an inbound request,
approval notification, native Work action or outbound handoff remains pending.
Once those lists are empty, the supervisor
retires the session before admitting new attention. The next work starts a
fresh session; Coord state, local files, and old transcripts are retained.
This uses the existing checkpoint, not role names, response labels, or URL
heuristics. Forge therefore normally keeps its session through a pending review
and repair. An explicit stronger-model selection starts a fresh session scoped
to that task, as described below. After Lens sends a disposition, its review request is settled; a later
review starts fresh and can retrieve still-valid findings from Coord.
The injected prompt explains conditional recovery with `read_room`. For a
known room message sequence N, `since_sequence=N-1, limit=1` retrieves the
next retained message; the agent checks that its sequence really is N before
reusing it. The room-history cursor is separate from the supervisor's attention
cursor. History reads do not complete requests, create assignments, or wake
agents. The role contracts keep ordinary handoffs self-contained and give
follow-up reviews a direct reference to the prior disposition.
Each launched turn receives
the resolved canonical checkpoint and performs the work. If the role contract
requires an outbound handoff before the inbound request can complete, the turn
sends that handoff and exits; the supervisor records its correlation and waits
outside the harness. Absence of the downstream response at the start of the
turn is not itself a blocker. Once the request has a genuine terminal outcome, the
turn sends its declared response to every role in the handoff's `response_to`
list and exits. It does not call or re-arm `wait_for_coord`; waiting is
supervisor transport behavior rather than an agent task.

When checkpoint capacity permits and no stronger-model repair is selected, the
supervisor receives one bounded attention page at each safe cycle boundary.
With runnable work, the receive timeout is zero; an empty page still continues
the existing task. Idle work and tasks suspended on downstream handoffs use the
configured wait timeout. New attention alone does not clear an uncertain turn.

Codex and Pi expose the same canonical `send` operation through their tool interfaces. The supervisor normalizes each successful result into one
outbound-send event before it evaluates a terminal response or records an
outbound handoff. Downstream behavior does not depend on the selected harness.

The canonical send receipt includes `attention_recipients`, with each recipient's
agent ID and attention ID. The supervisor stores the downstream recipient's
attention ID as `request_attention_id` in the awaiting handoff. A response must
repeat that exact request ID, as well as the declared room, sender, target and
response kind. A delayed response for an earlier request leaves newer requests
pending, including requests for the same target.

An older checkpoint or send receipt can lack `request_attention_id`. The
supervisor preserves that handoff and its parent suspension, but no response
can complete it automatically. Retained request text alone does not establish
the missing ID. Preserve the checkpoint and reconcile the identity from
canonical send evidence before resuming that work. Do not replay the send or
guess an ID from a response.

A failed wait or canonical-object resolution cannot advance the safe cursor.
Harness exit code 0 and model text are not work-completion evidence.

Native `publish_work_output` records the holder's exact output and execution
outcome under current claim and target generations. It does not settle a
message request or replace its declared handoff. With native work enabled,
actionable `work_changed` attention routes current assignments to their selected
participants. Without native work enabled, keep the approved message path.
An interactive worker uses the same native claim and publication authority
without a supervisor.
Assigned checks and challenge response work also use native claims and retain
their exact subjects. Their answers and dispositions do not settle a supervisor
message request. Native assignments need no parallel review handoff. See the
[native review contract](coord-reference.md#assigned-checks-and-peer-challenges).

Each factory agent also has a room named `<agent>-agent`. The supervisor sends
useful harness events to that room without attention. Codex JSONL is retained
as emitted. Pi telemetry retains sessions, turn lifecycle, complete tool
calls/results, final assistant text and usage, errors, and stderr; its
token-by-token deltas and duplicate transcript payloads are not stored.
Pi completion event retains summed token usage for that agent loop, including
tool-only assistant responses. The watcher shows these counts on its completion
line. `uncached` and `cached` are separate input counts; `reasoning` is part of
output, not an extra amount to add to the provider's `total`. The summary is
not a session lifetime total or a subscription charge. If an older retained
event has no usage, the watcher reports that the counts are unavailable.
The operator can send targeted natural-language direction to the agent in the same
room. Other agents can receive the retained stream when the operator grants
them receive permission; receive permission does not let them send or steer
the supervised agent.

The supervisor also sends startup, invocation-start, handled-error, trapped-signal, crash, and exit
events to this room. Harness stderr is retained as labelled stderr events. It
does not emit idle or heartbeat messages. An abruptly killed supervisor cannot
report its own death; runtime supervision is a separate concern.

On the operator host, use the installed CLI. Replace `ROOT` with the
selected instance root and `AGENT` with the configured supervised agent name.
Open its activity view in an ordinary terminal or tmux pane on Linux or macOS:

```bash
safeyolo --instance-dir PATH agent watch AGENT
```

The command selects the activity room from the staged supervisor configuration.
It reads the existing supervisor checkpoint and follows that room's retained
events. It does not read private Codex rollout files. The compact view shows
turns, reasoning summaries, tool activity and completion. Coord send summaries
include task or response headers, so `DONE` and `BLOCKED` remain distinct from
the end of a model turn. Approval tool summaries show the approval reference,
decision and returned status without dumping the approval payload.

Lines marked `= observation:` describe the checkpoint. They show its phase,
thread, pending task targets, pending handoffs and failure count. The command
checks for changes once per second. It reports a replaced thread, missing or
unreadable state, and malformed state. If the configured identity or activity
room changes, it asks you to reattach after checking setup. It keeps following
the originally selected room while the checkpoint is unavailable.

A checkpoint does not prove that the supervisor is alive. The view marks a
checkpoint stale when its age exceeds the configured wait, startup, work,
completion-grace and maximum-backoff time bounds added together. Staleness is
an observation, not a stop or recovery action. Use `agent diagnostics AGENT`
to inspect the runtime. A supervisor restart emits a startup event. The room
stream continues across bounded turns, supervisor restarts and thread changes.

The named view uses compact rendering, credential redaction, 30 recent messages
and a 600-character text limit by default. Use `--history`, `--since`,
`--max-text`, `--once` or `--plain` to adjust the view. Long terminal rows keep
the existing continuation gutter. Ctrl-C detaches the observer. Starting and
stopping it does not start or stop the agent, send messages, consume attention,
advance supervision cursors, or write a checkpoint or lock file.

For direct room observation, use `safeyolo --instance-dir PATH coord watch ROOM`.
That command renders a mixed operator and agent timeline. Use
`--raw` to show each message body without event summarization, or `--json` to emit canonical
Coord messages as JSONL. The rendered view uses colour on a terminal; use
`--no-color` or `NO_COLOR` for plain output. The default shows the complete
rendered content after canonical log-safe control-character handling; use
`--redact` to hide common credential patterns. Raw mode makes terminal controls inert; JSON mode preserves the exact payload
with JSON escaping. `--redact` changes display only. Use `--max-text` to opt in to a
rendered event-text limit. The watcher also supports `--history`, `--once`, and
`--show-unknown`. Direct room observation does not poll the agent's checkpoint.

If NATS becomes unavailable, the watcher reports the lost connection and
retries with bounded exponential backoff from the same cursor. It reports
recovery after a successful read or wait. A large harness event is retained as
one bounded record with a short summary, the beginning and end of the original
event, its original byte count, and its SHA-256. The watcher marks the omitted
middle explicitly.

In factory mode, the approved snapshot may declare one `operator_input` edge.
Only its destination role admits bounded natural-language direction, and only
when coord reports the canonical sender kind as `operator`. Declared leading
types remain compatibility shorthand; neither the CLI, coord server, nor
supervisor parses natural language. Canonical operator messages have no agent
ID or agent name. The supervisor normalizes those null fields only after
checking the sender kind and checkpoints the message as non-terminal input.
Operator messages use the supervisor's shared 64 KiB UTF-8 message limit, with
no separate operator limit. It never lets an operator message impersonate an agent
handoff or peer text impersonate operator direction.

Factory workers also admit canonical `brief_changed` attention as trusted
operator-authored standing context. Preflight refreshes the current brief for
every configured room where the worker still has receive permission, so a
restart cannot lose a brief whose attention cursor already advanced. A brief
does not create in-flight work, require a terminal response, or trigger an
automatic runtime transition. Peer message text that looks like a brief has no
such authority.

For each returned object, the supervisor atomically stores a narrow canonical
checkpoint before it adopts the returned cursor. In message mode, only a `TASK` from a
configured coordinator with an absolute `target` URL and exactly
`assignee=<worker-name>` becomes work. That task stays in flight until the
supervisor observes a canonical `DONE`, `BLOCKED`, or `FAILED` in the same room
with the same target and its exact `attention_id`. The URL locates the work; it
does not create a durable work object or claim. If a terminal send reached
coord but the local execution event was lost, the supervisor checks
bounded canonical room history after the task sequence.

The coord wait is identity-wide. Attention from an authorized room that is not
configured for this worker is checkpointed as ignored before the cursor moves.
It cannot route work to the worker or wedge later waits.

If the harness stops after delivery, the supervisor tries the exact session first.
If that session is unavailable, a new thread receives the bounded canonical
in-flight checkpoint. An older cursor can replay retained attention safely;
the supervisor keeps a bounded set of stable attention IDs for deduplication.
That historical list stays in the state file and is not included in the model
prompt. Active work and handoff identifiers remain in the supplied checkpoint.

## Native work delivery

A supervisor can consume native work with `native_work: true` in its private
configuration. Select one control mode for that agent: an interactive coding
session or its supervisor. The interactive session uses the same native Work
API; it does not need a second ownership or review record. Keep the live
Factory's approved control configuration intact. A Factory snapshot with
`[work]` stages `native_work: true` for its declared supervised roles and
selects [native policy](factories.md#select-native-work-policy). It can omit
message handoffs. A Factory without that selection keeps its message protocol.
An interactive participant can remain outside the supervised roles with access
to their room. Native assignment does not change that participant's control
arrangement or start a supervisor for it.

Native delivery requires room `send` and `receive`. Generic execution wakes
only the explicitly assigned agent. Unassigned open work remains available for
an explicit claim. Checks name their reviewer; challenges name their responder
and deciders. Selected requirements name acceptance deciders. Delivery never
changes those authorities or the immutable output producer.

For a `work_changed` edge, the supervisor verifies its original work ID, room
and version. It then calls `read_work_actions` for current participant actions,
including newly ready acceptance on a review's root work. Unrelated changes,
already received results and retired assignments cause no model turn. A
historical exact-subject check remains assigned until answered, cancelled or
reassigned; output replacement alone does not cancel that check or resolve an
objection.

The supervisor saves each action in `native_in_flight` before calling
`receive_work_action` and advancing attention. Coord stores an immutable
receipt under the participant's canonical `action_key` in its existing operation
ledger. A claim remains part of the original execution delivery. A changed
assignment generation, response or acceptance basis can create a new action.
Partial pages retain their attention cursor until every relevant action fits
the existing checkpoint bound.

An authorized `continue_work` selects another generation for the same retained
participant after execution or a check has completed. It uses this same action
and checkpoint path. The worker reads current Work and `work.continuation` for
the reason and findings/input references, then reuses its retained active claim.
Only `complete_work` or `answer_check` settles that new attempt. A result notice
does not select continuation or grant permission to repeat an uncertain external
effect. See the [continuation reference](coord-reference.md#continue-with-the-retained-participant).

After restart and after each turn, the supervisor reads current native actions.
Canonical completion, answer, response, disposition, cancellation, reassignment
or supersession retires the corresponding actionable delivery. Model prose,
process exit and `turn.completed` do not. Informational result deliveries have
`requires_action: false` and can be consumed by a completed turn. Pending native
actions remain in the checkpoint through uncertainty. Disabling `native_work`
or removing their room is refused while those deliveries remain pending.

A delivery receipt does not prove execution, review or acceptance. Recover an
ambiguous native write with its original operation ID and inputs. Read current
work separately before acting on an old receipt. For uncertain external effects,
inspect their own authority and retained artifact before repeating anything.
Neither delivery nor generation fencing promises exactly-once external execution.

## State and failure bounds

For standalone guest supervision, the state file is
`~/.safeyolo/coord-supervisor-state.json`. Factory state is in the selected host
instance's `agents/NAME/coord-supervisor-state.json`, outside writable guest
mounts. Factory diagnosis, start, setup and release use that same file. Stopped
preparation moves current progress there without trusting guest observations or
guest PIDs. Atomic replacement and a single-owner lock protect the checkpoint
across dispatcher restarts. It contains only:

- one harness session ID;
- one safe attention cursor;
- at most 256 recent attention IDs;
- at most 16 narrow message or native work deliveries that are still in flight;
- at most 16 independently correlated outbound handoffs awaiting responses;
- one current, bounded brief revision and Markdown body per configured room;
- an optional task-local repair selection and its canonical selecting message;
- one invocation and its checkpointed action batch, plus the latest capacity
  decision when one was witnessed;
- the owned process identity while an invocation is running (the guest cleanup
  owner separately retains its process group and at most 64 live descendant
  birth identities); and
- a bounded consecutive-failure count.

It does not contain harness execution transcripts, provider responses, proxy
credentials, subscription credentials, agent tokens, or room history. Coord
remains the source of truth. The file is recovery bookkeeping, not a second
queue.

For operator-requested abandonment of checkpointed work, use the host-side
[`factory release` recovery action](factories.md#release-stuck-work-after-stopping-its-agents).
It requires affected agents to be stopped, preserves unrelated work, and uses
this supervisor's decoder and atomic writer. It does not add a runtime cancel
protocol or a new checkpoint schema.

Startup checks the Agent API, the selected harness's agent-local subscription
login, and its Coord adapter. Every later cycle checks Agent API health and
receive permission for each configured room. A failed preflight, failed or
invalid wait, or unavailable dependency does not advance the cursor or launch
the harness. Repeated failures use exponential backoff with a cap. Agent API failures
retain their bounded path, HTTP status, and retry classification in supervisor
events. A successful later cycle emits a recovery event.

### Deadlines

The external attention long poll has its own bounded HTTP timeout. Once work
is accepted, harness startup and work have separate absolute deadlines. The work
deadline is set once when the turn starts; later output cannot extend it. The
invocation also keeps a hard overall bound.

### Process cleanup

On timeout or abnormal exit, the supervisor signals only the process group
that it created for that harness invocation while its leader fingerprint is
still verified. After the leader exits, cleanup never signals the numeric
process-group ID. It uses PID handles and matching start-time fingerprints for
recorded descendants.

On Linux, the supervisor also acts as a child subreaper, so repeated recovery
does not accumulate orphaned code-mode children or zombies. The supervisor
requires Linux PID handles and fails closed before recovery if the kernel does
not provide them. The command uses the Linux PID-handle syscalls. Supervision runs in
the Linux guest; host staging also runs on macOS.

### Restart recovery

On supervisor restart, cleanup opens a PID handle for the recorded leader and
rechecks its start fingerprint and process-group identity. While that verified
handle remains open, it snapshots and terminates the live invocation group.
Recorded descendants that escaped into other groups still use individual PID
handles and fingerprints.

A restart with accepted attention preserves that attention before launching a
turn. A restart after an interrupted turn cleans up the owned invocation and
marks its work uncertain. The recovery prompt requires inspection of retained
Coord history and the working tree before another write. A saved terminal
checkpoint deduplicates the completed attention and does not dispatch it again.
SafeYOLO starts with fresh state. It does not convert Python-era
checkpoints or import old credentials. This replacement does not upgrade or
restart an already running factory.

## Configuration

### Context messages and protocol warnings

Factory TOML can declare informational routes separately from work handoffs:

```toml
[[updates]]
type = "CONTEXT"
from = "coordinator"
to = "owner"
fields = ["target"]
```

The matching message starts `CONTEXT target=<absolute-url>`. The declared
sender role, receiver role and exact header fields must match. Its body carries
the update. It is supplied once as context, creates no assignment, and needs no
terminal response. Other factories can name their own update types and fields.

An unknown or malformed agent message targeted into a configured factory room
is retained with `protocol_warning` and delivered as information. It cannot
create an assignment, satisfy a response, or clear a waiting handoff. The
supervisor also reports the message reference and mismatch on stderr, in its
agent room, and in a factory-room `PROTOCOL_WARNING` notifying the sender and
coordinator. The operator can see that shared diagnostic. Publication is
best-effort: a send failure is reported on stderr and never removes the
checkpointed original. Canonical sender identity still governs authority;
the diagnostic's body prefix does not prove supervisor authorship.

Diagnostics themselves are informational and generate no further warning or
acknowledgement. Ordinary attention deduplication prevents repeat delivery.
An unrelated room remains outside this worker's configuration.

### One stronger repair round

An optional role `repair` table selects one stronger set of arguments. See
[`backlog.toml`](factories/backlog.toml) for the complete Codex example.
For a Pi owner, both ordinary `roles.owner.args` and `roles.owner.repair.args`
use Pi syntax: `--provider openai-codex --model MODEL --thinking LEVEL`.
The harness itself does not change.

`after_rounds` and `max_rounds` are coordinator instructions: the coordinator
counts completed fix-and-review rounds from Coord, selects escalation, and
asks the operator if the stronger rounds are exhausted. They are not supervisor
invocation counters. The selecting message has this exact first line:

```text
REPAIR target=<original-task-url> attention_id=<original-task-attention-id>
```

`REPAIR` is the example's configured `request` value. Only the policy's `from`
role can select a matching active task it originally assigned. Its body must
supply the relevant findings or exact Coord references. A stale or mismatched
selection becomes a visible protocol warning, not a new task.

The supervisor checkpoints that selection, uses only the named task and
selecting message as invocation inputs, and preserves other pending work for
later. It overrides matching model arguments while retaining the launcher's
instructions and other arguments. It does not alter the checkout or saved
agent defaults. Selection takes effect at the next invocation, not by
interrupting a running harness. It survives a restart while that repair is
unfinished, but expires at the next configured `release_on` handoff or the
original task's terminal result. Retained history recovers expiry if the send
event was lost. A changed factory snapshot or released task also clears it.
Selection and expiry appear in the agent room.

The selected turn is instructed to finish after its handoff. The next task uses
ordinary arguments and a fresh session. This is model selection, not a sandbox
restriction: the model still has the agent's ordinary tools and workspace.
Checkpoints use `safeyolo.coord-supervisor/v1`. Repair selection keeps
the same declared role routes and exact task correlation.

### Runtime settings

The host setup writes the private, non-secret configuration file
`~/.safeyolo/coord-supervisor.json`. In factory mode that configuration
also binds the immutable operator edge and handoff table from the approved
snapshot. Its `harness` value is exactly the role's approved `codex`, `pi` or `claude`
selection. It contains no inferred workflow state. The defaults are:

| Setting | Default | Purpose |
|---|---:|---|
| `native_work` | false | Consume native assigned work and review transitions in configured rooms. |
| `wait_seconds` | 300 | One supervisor-owned Coord long poll. |
| `page_limit` | 16 | Maximum returned and in-flight objects. |
| `startup_timeout_seconds` | 480 | Bound before a launched harness turn starts. |
| `work_timeout_seconds` | 3600 | Bound after a harness turn starts. |
| `completion_grace_seconds` | 90 | Exit grace after a harness reports its completed turn. |
| `backoff_initial_seconds` | 5 | First retry delay. |
| `backoff_max_seconds` | 300 | Crash-loop retry cap. |

Stop the agent before you edit these values. Keep `wait_seconds` at or below
the Agent API maximum of 300 seconds. Codex's MCP timeout is independent of the
supervisor-owned wait. The supervisor rejects invalid or unbounded values.

## Debugging with a fake Codex harness

The command reports failures on stderr. Use `inspect-state FILE` to
read the bounded checkpoint summary. This command does not change state or
release work. `supervise --once` runs one external-wait cycle and at most one
model invocation. A successful process exit does not establish task completion.

After confirmed activation of a disposable nested worker, use its retained
checkpoint for the commands below. `contrib/codex-coord-supervisor-fake-codex.sh` can replace
Codex through `SAFEYOLO_CODEX_BIN`. It satisfies the subscription-login
preflight, captures each invocation's argv and stdin prompt, and emits minimal
valid Codex JSONL without making a model request:

```bash
export SAFEYOLO_CODEX_BIN="$PWD/contrib/codex-coord-supervisor-fake-codex.sh"
export SAFEYOLO_FAKE_CODEX_CAPTURE_DIR="$HOME/safeyolo-fake-codex"
/home/agent/.safeyolo/safeyolo-coord supervise --once
```

Use a disposable nested agent and state file because a real Coord attention
page is still resolved and checkpointed. Set `SAFEYOLO_FAKE_CODEX_EVENTS` to a
JSONL file when a test needs events other than the default `thread.started`,
`turn.started`, and `turn.completed` sequence.

Pi parity is exercised with a fake JSON-mode Pi process in the supervisor test
suite. That proof covers session creation and exact resume, direct `send` tool
results, the common terminal checkpoint, and agent-room telemetry without a
model request.

To exercise Pi's extension tool definitions with deterministic native-command results,
run `node cli/tests/run_pi_coord_extension.mjs /path/to/pi-coding-agent` using
an already installed Pi package directory. This checks model-visible history,
pagination metadata, cancellation, errors, and send results. It does not prove
that a model chooses to recover history in a live task.

## Room setup and MCP use

On the operator host, use a fresh instance with registered agent
identities. Replace `worker` with that instance's registered worker name. The
commands below start the instance's owned NATS process, create one room and
grant that agent send and receive permission:

```sh
safeyolo coord start
safeyolo coord room create backlog
safeyolo coord grant backlog worker
```

The first start obtains the pinned NATS binary through the configured network
route. `coord start --binary PATH` uses an existing matching pinned binary.
`coord status` reports running, stopped or unknown ownership. `coord stop`
stops only the instance's verified owned NATS process. Restart uses the same
instance, SQLite membership and JetStream messages. Old waits can fail and
reconnect; live subscriptions do not survive the process. If NATS is unavailable,
Coord reports unavailable or an unknown send outcome. Unrelated permitted proxy
traffic continues. Inspect history before repeating an uncertain send.

Inside a staged guest, `safeyolo-coord mcp` exposes the authorized Coord tools
over JSON-RPC stdio. `safeyolo-coord call TOOL` reads the tool arguments from
standard input and prints the canonical Agent API result. Both use the guest's
proxy and fresh `/app/agent_token` for each call. They do not use an operator
token or accept a caller-selected agent identity. The bundled launcher restores
the guest's current proxy and certificate environment before execution.

Local deterministic protocol tests establish transport and checkpoint behavior.
They do not establish that a real model discovered or chose to use the tools.
One observed real Codex send/read/wait journey remains required for G4. Full
Agent API/VZ and Python-unavailable package journeys remain separate proof.
