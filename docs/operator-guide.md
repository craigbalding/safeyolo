# Manage SafeYOLO access and traffic

Use SafeYOLO on the host to inspect an agent's activity and decide its access
requests. You are the operator: the person managing the installation. An
instance is one installation's configuration and runtime state. An agent is
a named sandbox with its own persistent home and the workspace you selected.
You can manage an individual agent without a factory or an assistant agent.

## Start with an installed instance

Use your ordinary account on the Ubuntu or Apple Silicon macOS host that owns
the instance. For a new installation, follow [install and start](installation.md#install-and-start),
including its platform prerequisites and prepared guest assets. Then follow
[configure and use an agent](installation.md#configure-and-use-an-agent).
That example creates `work` and opens its guest shell. A shell is sufficient
for the access example below; no model login is required.

Open a second terminal on the same host, under the same account. The installed
command selects its own installed instance. These examples use the default
installation at `$HOME/.safeyolo`. For another instance, use the
[custom-instance reference](installation.md#other-installation-paths) and the
matching file paths. Do not reinstall over existing state.

```sh
safeyolo --version
safeyolo status
```

`--version` identifies the executable's source and build profile. `status`
leads with the selected instance, proxy observation and a readable agent table.
Use `safeyolo agent list` to find saved agent names. The examples below use the `work` agent
created during setup. Check that the instance and agent match the guest terminal
you opened. A running proxy alone does not mean that the agent is running.

Use `safeyolo agent add NAME FOLDER` to set up and start an agent. The folder
can be `.` for the current project. Use `--no-run` to save the settings for
later or `--sandbox-only` to start only the sandbox. From any directory,
`safeyolo agent start NAME` uses that agent's saved project folder and mounts.
`agent config NAME --show` shows saved settings and `agent diag NAME` runs the
ordered agent checks. `agent remove NAME` previews removal and asks for
confirmation in a terminal. Use `--keep-home` to preserve the agent's private
home, and `--yes` for explicitly confirmed automation.

New launches use a readable workspace basename by default. `--name` keeps an
explicitly selected name; a conflicting saved binding requires another name.
An approved Factory snapshot binds role names; its owner must update that
binding before renaming. Agents with saved Lab intent retain their Lab name;
this command does not rename Labs. To rename an ordinary saved agent, stop it first, then use
`agent rename NAME NEW_NAME`. This keeps its durable identity, home and policy
grants.

Human output is the default, including when redirected. Select `--json` for
complete structured records. `safeyolo` and bare command groups show navigable
help before any instance lookup. `doctor` orders prerequisites before dependent
probes and reports pass, warning, failure, skip and unknown counts. Its exit
status is 1 for a failed or unknown required check, and 0 otherwise. Plain `doctor`
leaves services unchanged. A skipped check is not a pass.

The [operator CLI specification](../proxy/operator-cli.json) drives native
command discovery, aliases, output, prompts and input choices. Run
`safeyolo cli reference > safeyolo-cli-reference.html` to browse the command
syntax and approved interaction scenarios for a candidate build. Those scenarios
are specification inputs, not captured execution results. `safeyolo cli spec`
prints the exact specification used to build that binary.

Doctor reads the configured audit path and retained flow database, including
when the proxy is stopped. It reports log size, available audit disk space,
retained flow count and unreadable storage. These checks do not create a missing
database or repair damaged evidence. A successful current approvals read reports
the number of pending decisions; review them with `safeyolo watch` before deciding.
The live traffic view and retained database are separate observations.

Keep the operator credential in the instance's `data/admin_token` on the host.

For connections between instances and separately scoped support, notices,
approval reviewers and factory directions, follow [guided federation and
authority setup](federation-setup.md). It includes editing and named revocation.

## Recover when an agent cannot reach its model

Use a terminal on the host that owns the instance. Run the following command
as the operator. It needs no remote inference. For a different instance, put
`--instance-dir PATH` before the command name throughout this procedure.

```sh
safeyolo doctor --recover
```

Doctor prints its build and each finding as the checks run. It checks the
saved policy, trust and local token files before offering a service change.
If the proxy is absent and Admin refuses the connection or lacks dynamic
readiness information, Doctor can offer to start the proxy. A stopped
instance with running sandboxes makes Doctor exit 1. An idle instance
can warn about the stopped proxy without failing.

If an owned proxy stops answering Admin, Doctor checks the configured
agent sockets separately. **Any HTTP reply rules out a complete stall.**
Doctor withholds restart on an inconclusive check, including a missing
socket. If every listener times out, Doctor can offer a graceful restart.
A restart interrupts active requests and loads the saved settings.
**Running agent sandboxes stay up.** Startup reuses healthy managed NATS
and can download its pinned binary if missing.

Press Enter or `q` to decline. If you enter `y`, Doctor saves local evidence
before it acts. It checks the selected process and Admin again and repeats
the listener check for a restart. If the saved configuration or policy
changes during diagnosis or review, run Doctor again.

If the proxy does not stop within five seconds, Doctor asks whether to
**force-restart only that proxy**. Press Enter to decline. The earlier
shutdown request can still take effect. Enter `y` only if you can accept
losing in-flight requests. Doctor repeats the checks and verifies that the
same process still belongs to this instance before it kills the proxy.
It leaves managed NATS and agent sandboxes alone.

Doctor rechecks local health after the attempt. Send a short test message
to check remote inference before repeating interrupted work.

If you also need to stop managed NATS, the following commands kill both
verified services and start them again. In-flight requests and unsaved
messages can be lost. Add `--all` to the stop command only if you also
intend to stop the sandboxes.

```sh
safeyolo stop --force
safeyolo start
safeyolo doctor
```

If ownership is uncertain, inspect the reported instance with `status` and
`coord status`. Force still requires local ownership evidence.

If the problem affects room messages, check `safeyolo coord status`.
Doctor asks a connected broker for JetStream account information. A
timeout fails the check. A disconnected client leaves delivery unverified.
If the managed broker is stopped, use `safeyolo coord start`. Check with
the recipient before resending a message that lacked an acknowledgement.
Also check `safeyolo policy show` for a failed activation. The running proxy
uses the last successfully activated policy for room access. An invalid saved
edit does not change that authority. Correct the saved policy and check that
activation succeeds before relying on changed permissions.

### Support note for a disconnected turn on gVisor

If the interrupted turn reports a disconnected stream, keep the current
session open. After Doctor verifies the proxy, send a short, harmless
message in the same conversation. Check that the agent receives a new
reply. Before repeating work, check whether the interrupted turn already
made changes.

In a Linux test with gVisor `systrap`, a running Codex client completed a
turn before the proxy stalled. During the stall, the endpoint still
answered on the host. The stalled turn never reached the endpoint.

| Proxy behavior | Recovery and observed result |
|---|---|
| The proxy stayed frozen through Doctor's five-second shutdown deadline. | The operator accepted the separate force prompt. Doctor replaced only the proxy and verified Admin. The interrupted turn failed. A fresh turn succeeded in the same conversation. |
| The test released a second freeze when the termination signal was pending. | Doctor restarted only the proxy. The same NATS process kept running. A fresh turn succeeded. |

The sandbox kept the same run identifier, gVisor process and guest relay
through both recoveries. The same managed NATS process kept running.
Codex kept the same process identifier, start time
and conversation identifier. The proxy logged distinct successful requests
to `/v1/responses` for the baseline and both fresh turns.

The test used Codex 0.115.0 and a controlled streaming endpoint on a
Debian virtual machine. External provider access, message durability and
other sandbox backends were outside the test.

### Save evidence for later analysis

On the owning host, choose a **new** directory outside shared workspaces.
For example, if the path below is unused, run the following command to save
a summary without starting or stopping anything.

```sh
safeyolo doctor --capture "$HOME/safeyolo-incident"
```

The private directory contains `before.json`. With `--recover`, an attempted
action adds `after.json`. If you omit `--capture`, accepted recovery creates
a directory under the instance's `logs` directory. If capture fails, Doctor
does not attempt recovery. Files stay on the host until you remove them.

In `after.json`, check `recovery.failure_reason` for the cause of an
unsuccessful recovery, such as `shutdown_timeout`, `ownership_changed` or
`configuration_changed`. A successful forced restart has a null failure
reason. The fields `graceful_shutdown_timed_out` and `force_confirmed`
preserve the earlier timeout and the operator's decision.

Review paths, agent names and request identifiers before sharing the files.
They include build information, check results, storage counts, probe
observations and selected failure and reply metadata from the last 256 KiB
of the current audit file. When you capture evidence or review recovery,
Doctor also looks for recorded request diagnoses in the last 4 MiB of that file.
It keeps the scoped facts for those earlier attempts. Check the audit state,
omitted prefix and invalid row count. The byte limits are in `recent_bytes`
and `diagnosis_search_bytes`. Rotated files are outside this sample. The summary omits
raw logs, requests, responses, token values and command lines. The full
`doctor --json` report can contain sensitive live details.

In `before.json`, use `build.definition_version` to identify the installed
definitions. Match `audit.traffic` observations by instance, runtime and
request ID, then check agent and sandbox run where available. Each
observation includes its event time and source.

If a local Coord sender lost the response, ask for its `attempt_id`.
On the host with jq installed, run this read-only lookup in the capture
directory. Replace `ID` with the sender's 32 lowercase hexadecimal digits.

```sh
jq --arg id 'ID' '
  .audit.traffic[]? | select(.attempt_id == $id) |
  {agent, sandbox_run_id, instance_id, runtime_id, request_id,
   source, stage, cancelled, message_id, sequence}
' before.json
```

Check the sender and sandbox run before using the returned request ID.
`coord.send_received` records authenticated arrival before the proxy reads
the body. `coord.publish_progress` shows how far the send got. If more
than one request matches, keep the sends separate. The agent can also
query `/explain?attempt_id=ID` from the same run. A local write can
finish before the proxy sees any headers. A missing match leaves
arrival unknown.

If a search misses an attempt, check `audit.notice` or the scoped log
lookup's `search.notice`. A bounded search can exclude a request still on
disk. Repeat the same lookup with a larger `--lines` value when rows were
omitted. For a conflict, compare the runtime, agent, sandbox run and
connection IDs before combining evidence. After a watch feed recovers,
check retained history separately for the interval you missed.

### Locate a stalled or unfinished request

Run `safeyolo doctor` while the client is waiting. Check pending approvals
and the live traffic view. Doctor prints a scoped command for the first
pending request it can identify. Use `doctor --json` for the other visible
requests under the `traffic` check's `details.pending`. The capture stores
these under `pending`. The agent can check the same request through
`/explain` when it has the request ID.

- `pending.connection` means connection setup was observed before HTTP
  sending began. `pending.headers` includes the upload and the wait for
  headers. `pending.body` means headers arrived. `pending.request` leaves
  the stage open. Check the approval queue before assuming a network fault.
- `waiting.body` and `waiting.stream` describe a recorded pause before
  the first body bytes or between chunks. Check for a later terminal record.
- For an empty 200, an interrupted body or an early downstream release,
  compare the recorded byte counts and protocol state with the client's
  last event. HTTP completion alone cannot prove the model finished a turn.
  Reconcile any work already performed before retrying.

### Interpret the host checks

- If a listener update times out, run `safeyolo doctor` again after the
  reload. The Admin check compares the saved listener update ID with
  readiness. An unconfirmed update can coexist with responsive sockets.
- Compare Admin readiness and runtime identity with each agent socket
  probe. A responsive listener rules out a completely frozen proxy. A
  guest relay record belongs to a specific sandbox run. Confirm the
  current route from inside that sandbox.
- A recorded NATS process, matching endpoint and connected client each
  answer a different question. Check the JetStream response and, for an
  uncertain publish, check the room's retained history before resending.
  After a failed query, Doctor checks the matching managed broker's
  monitor. Only an explicit disabled response confirms disabled JetStream.
- Compare saved and active policy even if a reload failed. Check feed
  availability and freshness separately. `audit.recorded_conditions`
  contains the last sampled event for each reported condition, with its
  runtime and timestamp. A later successful reload can supersede an error.
- Check storage space, memory and open descriptors. A truncated descriptor
  count is a lower bound. Use `safeyolo resources` for current measurements
  if Admin is available. Preserve evidence before clearing any data.

### Identify the source of a request failure

Doctor shows the latest recorded diagnosis with its timestamp, agent, request ID and next
check when one is available. Match the attempt before acting. In
`doctor --json` and `before.json`, read `audit.diagnoses`. For an older
attempt, use the scoped `logs request` lookup with a large
enough `--lines` window. The same results appear under `diagnoses` in
`logs request` and the agent's `/explain` response.

- For 428, distinguish `context.missing` and `context.malformed` from network,
  credential or service gateway approval. Check current approvals separately.
- For 403, check the named guard, scanner, gateway or protected local port.
  A gateway route challenge can exist before anyone requests approval.
- For 401, distinguish a missing or rejected Agent API authorization from
  `upstream.401`. A parent proxy can refuse CONNECT with 407 even when the
  client sees 502. Look for `parent.407` on the CONNECT request.
- A response scanner block can replace an upstream response with 502.
  Verify the outcome before repeating a write. Credential injection can
  fail locally with 503 before the service receives the request.
- `upstream.*` identifies the next hop. For `unresolved.access` or
  `conflict.access`, check the [evidence and next steps](diagnostics/graph.md#access-decisions).
  A status code alone cannot establish the cause.

For DNS, TCP and TLS, check the recorded route and first failure stage.
A CONNECT 200 can precede a failed TLS exchange. Distinguish a client
trust alert from an invalid local signing CA and from upstream certificate
validation. Check the affected trust store and certificate dates. A generic
handshake error alone cannot identify a certificate fault.

### Distinguish a local failure from an upstream 502, 503 or 504

Read the diagnosis for the exact attempt. Check `stage`, `category` and
`hop_status` when present. A client timeout by itself cannot establish
that any server returned HTTP 504.

- `upstream.502`, `upstream.503` and `upstream.504` mean the proxy received
  that status from its next hop. The origin may be behind another gateway.
- `circuit.open` or `circuit.half_open` identifies local admission control.
  Check the current circuit and the requests that preceded the block.
  `retry_after_seconds` was recorded at the time of the request.
- `parent.http_refusal` reports a parent CONNECT response. For example, a
  parent 503 can produce a client 502. `transport.*` names the first
  observed failure. A header error alone cannot prove a timeout.
- `proxy.response_failed` means the proxy received headers before returning
  a local error. Check whether a write completed before repeating it.
- `coord.unavailable` means an operation could not use coordination.
  Check `safeyolo coord status`. A healthy broker cannot confirm a specific send.
- For a local agent send, look for `coord.publish_progress` in the scoped
  request log or the Doctor capture. Compare `message_id` and `sequence`
  with `safeyolo coord history ROOM --json`. Ask the peer to check the
  same message. A broker acknowledgement proves neither peer visibility
  nor receipt of the HTTP response by the sender.
- `coord.publish_interrupted` means this handler stopped before publication.
  With `coord.publish_unknown` or `coord.publish_conflict`, keep the outcome
  open. A missing record or an empty history page cannot prove failure.
  Do not resend automatically.
- `coord.acknowledged` and `coord.attention_incomplete` mean the broker
  accepted the message. Investigate attention processing separately.
  Repeating the send could duplicate the message.
- For `gateway.approval_identity`, check the agent identity in the active
  policy. A 502 during binding does not establish a pending approval.

The [reference](diagnostics/graph.md#server-and-transport-failures) includes
gateway, policy and local API failures. Keep `unresolved.server` and
`conflict.server` open until you have more evidence.

### Identify the source of HTTP 429

- `network.budget` and `credential.budget` name the guard that blocked the
  request. Read `budget_kind` and `budget_scope` to identify the exhausted
  limit. The credential guard also checks the network budget.
- `upstream.429` means an upstream hop returned 429. That hop could be an
  intermediary. Check the outcome before repeating a write.
- `unresolved.429` means evidence is missing. `conflict.429` means the records
  disagree. A Retry-After header alone cannot identify the cause.

A diagnosis describes a recorded attempt. It cannot authorize service
recovery or establish that a client received a response.

The [generated reference](diagnostics/graph.md) lists the check IDs,
request findings and service offers. The [JSON inventory](diagnostics/facts.json)
uses the same IDs. The audit sample records past observations. Doctor
bases service offers on current checks.

### Find the next check

For the example agent `work`, inspect client and relay observations on the
host. Use the log help for copyable `jq` queries. Install `jq` on the host
to run those queries. A larger `--tail` includes more records before event
filtering.

```sh
safeyolo agent diagnostics work
safeyolo logs --help
safeyolo logs --agent work --event traffic.flow --tail 500
safeyolo logs --agent work --event traffic.response_progress --tail 500
```

In `safeyolo doctor --json`, find **Request pipeline and egress controls**.
Each listener with a trace has a `triage` array under `details.agents`.
Its node IDs match the agent troubleshooting graphs. For example,
`cls.trace_bypassed_prior_response` means an earlier control responded.
Use the zero-based `step` index to find the affected control in `steps`
and inspect the preceding decisions. A local probe cannot establish
whether the agent's inference request reached its provider.

To get a suggestion from a short English symptom, omit secrets and work
content. Shell history can retain your input.

```sh
safeyolo doctor --symptom 'TLS handshake failed with 502'
```

The built-in CPU classifier compares words with six labelled examples.
It selects a fixed inspection command or reports no clear match. It has no
generative or coding capability. It requires no download. The classifier
can miss negation. For example, “no pending approval” can still suggest
checking approvals. Only measured checks determine which recovery Doctor
offers.

## Diagnose resource use

On the host that owns the running instance, use your ordinary operator account.
For another installation, put `--instance-dir PATH` before `resources`.
These commands read evidence and do not change retention or restart anything:

```sh
safeyolo resources
safeyolo resources --json
safeyolo resources --deep --json
```

The human report ranks retained payload owners by agent and destination/path.
Queries, fragments and URL user information are excluded. The same document
includes separate proxy and owned NATS process observations, capture and audit
queues, temporary buffering/decoding/export work, effective settings and recent
samples. A failed observation is unavailable, rather than zero use. Process
identities and broker start times identify restart boundaries.

HTTP logical lengths count references. Owned payload capacity counts a shared
allocation once. WebSocket disk spool lengths are separate from memory capacity.
WebSocket message-vector capacity and trimmed-message counts are included;
flow-record storage is an inline/container estimate with heap metadata excluded.
Resident set size (RSS), private/shared residency, application capacity, allocator
storage and disk lengths overlap; do not add them. Unexplained residency does
not prove a leak or fragmentation. The report lists uncovered owners.

`--deep` compares at most 4096 HTTP body references and 64 MiB of their logical
lengths, after releasing the retention lock. Hash matches receive exact byte
comparisons. Reported savings are hypothetical; no content is removed or
deduplicated. No body content or body hashes are returned.

NATS summaries use native monitoring. Deep detail uses the owned local
JetStream account's paged names and individual stream/consumer reads, with a
five-second deadline. Each stream page contains at most 16 streams; each stream
contains at most 32 consumer observations. Use `resources --deep --offset NUMBER`
for another broker client/stream page. To page one stream's consumers, use
`resources stream NAME --offset NUMBER --json`. Empty, disabled, partial and
unavailable results have different meanings. JetStream memory/file storage is
logical broker storage, not broker RSS. Arbitrary subjects and message content
are excluded. Client IDs alone do not establish an agent identity.

The existing memory monitor samples during idle periods every five seconds and
retains at most 120 compact observations. Sampled peaks are not exhaustive
allocation peaks. Gaps cannot establish recovery. Canonical
`ops.resource_condition` events record entry, escalation, continuing incidents
and recovery. Routine samples and diagnostic reads do not emit ordinary sample
events. The configurable defaults and current platform limits are in
[resource diagnostic settings](settings.md#resource-diagnostic-settings).

For an agent investigation, use the normal diagnostic discovery, request and
query tools. An existing sufficient grant permits immediate reads. Select
`resource_summary` for instance process/queue totals and compact history,
`resource_detail` for selected durable subjects and optional sandbox runs,
`resource_events` for historical resource conditions, or
`resource_instance_detail` for explicit disclosure of all instance subjects and
destinations. Pending or rejected requests disclose no evidence. The existing
approval, narrowing, expiry, revocation and continuation checks apply. A narrowed
run scope excludes a previously collected broader aggregate; use a new collection
operation for the narrower result. Access to evidence grants no repair authority.

Start with the largest measured owner and its effective settings. A growing
writer queue needs investigation of drain progress and storage errors; many
retained completed flows need examination of retention and ownership. When
application measurements do not explain RSS, keep that uncertainty explicit.
Use the separate allocator opt-in below when that expensive measurement is useful.

## Read allocator accounting

The authenticated operator `GET /stats` endpoint returns the ordinary statistics
without allocator sampling. To request a GNU/Linux allocator sample, use
`GET /stats?allocator=true` with the same operator bearer token. The sample runs
in the existing blocking report worker. It traverses allocator structures and
locks arenas, so concurrent allocation can be delayed. Request this detail when
investigating memory use; do not add it to frequent stats polls.

The additional `allocator` result includes process ID, source revision, build
profile, operating system, architecture, libc name/version, sampling time in
Unix milliseconds and resident set size (RSS) context. Its `bytes` object has
the GNU `mallinfo2` counters `arena`, `uordblks`, `fordblks` and `hblkhd`.
These describe allocator-visible occupied and free storage. They do not identify
resident or immediately reclaimable pages, per-thread caches, fragmentation
owners or a leak. RSS is a separate process observation, not a partition of
these counters. When `mallinfo2` is missing or the build is unsupported,
`status` is `unavailable`, `reason`
explains why and `bytes` is null. Unavailable RSS is also explicit and null.

## Schedule shell work

Inside a running standard Debian guest, use cron for recurring work and at for
one-off work. Jobs continue while the sandbox runs, even when its coding
harness exits. Follow the [guest scheduling recipes](../cli/src/safeyolo/agent_context/skills/safeyolo/references/scheduling.md)
for current environment and credentials, Coord messages, literal tmux input,
listing, cancellation, diagnostics and image rollout. For work that must be
triggered while a guest is stopped, use the separate
[trusted host recipe](coord-operations.md#schedule-an-operator-message).

## Run a disposable sandbox job

The default engine uses gVisor on Linux and Virtualization.framework (VZ) on
macOS. For the core Hyperlight and Hyperlight-Unikraft choices, use the
[engine prerequisites, pinned bundles and semantics](hyperlight-jobs.md).

On the host, use the account that owns the installed instance and its prepared
shared Trixie guest. Write a trusted job definition to `check.json`:

```json
{
  "gate_id": "source-check",
  "argv": ["/usr/bin/git", "-C", "/input", "diff", "--check"],
  "timeout_seconds": 30,
  "max_input_bytes": 104857600,
  "max_input_entries": 10000,
  "retain_bytes": 8192
}
```

Select the candidate directory on the host, then run:

```bash
safeyolo job run check.json --input /absolute/path/to/candidate
```

The command summarizes the observed exit, signal, timeout or interruption.
Select `--json` for input and rootfs digests, retained streams, byte counts and
hashes. Retained output is bounded by `retain_bytes`. Exit zero with complete
evidence returns CLI status zero; timeout returns 124. Observation, startup or
cleanup failures cannot report success. A printed `PASS` is ordinary job output.
The trusted caller decides how the observed result satisfies its gate.

Inputs are copied without following symbolic links and mounted read-only at
`/input`. `/work`, `/home/agent` and the rootfs upper are discarded after the
job. No durable configured agent, persistent cache, coding harness, host script,
Agent API token or Coord authority is supplied. Jobs run as UID/GID 1000 with
cleared capabilities and `no_new_privs`. Set `"privilege": "guest-root"` only
when the trusted definition needs guest root inside the sandbox.

Network is disabled by default. A public endpoint needs the gate's network
permission and `"network": true`; it needs no Service Gateway definition or
service grant. The gate's authority is independent of the invoking agent.
See the [Hyperlight client modes](hyperlight-jobs.md#network-access-through-the-delegated-proxy)
when using Core or Unikraft.

For a credentialed gate, the operator first
approves the stable principal through the existing Service Gateway commands.
For example, with the `github` service loaded and a stored credential named
`github-reader`:

```bash
safeyolo services authorize gate:source-check github --capability read_work --credential github-reader
```

Set `"network": true` in the trusted job definition and keep the proxy running.
Each run receives a temporary listener on that proxy and inherits the saved
`gate:source-check` policy. Service authorization alone does not bypass network,
credential, contract or risky-route checks. Those controls use the stable gate
principal; audit also records the transient `job-<run-id>` transport identity.
The job receives proxy and CA settings plus `SAFEYOLO_GATEWAY_TOKENS`, a JSON map
from service names to scoped gateway tokens. Provider credentials remain on the
host. The profile still has no Agent API or Coord access.

Closing the host delegation connection removes the temporary listener, including
when the host caller disappears. Normal job teardown waits for this revocation
before reporting success. A job never creates a saved gate grant. Existing
operator grants remain available for the next run until revoked or expired.

## Inspect TLS trust and passthrough

Use `safeyolo tls --help` to inspect the selected instance's public CA, select an
additional upstream CA bundle, or add/remove an exact TLS passthrough
destination. `tls ca --pem` exports only the public certificate, never its
signing key. Upstream trust and passthrough changes are saved for the next
proxy start; restart explicitly to activate them. Passthrough leaves TLS
encrypted end to end, so HTTP inspection and credential/route rules cannot
apply inside that connection. Network controls remain in force.

## Share a guest web app

Use the account and instance that own the running agent. Start the app inside
that guest and keep its HTTP port, for example 3000, distinct from a port on
your computer or on the SafeYOLO host. Discover the commands with
`safeyolo agent --help` and `safeyolo agent publish --help`.

Choose the access path for the consumer. Direct publication lets you use your
own browser. For a browser inside the guest, including webapp security testing,
use the guest browser and [desktop presentation](#open-an-agent-desktop) when
you need to interact with it. For another agent calling the app, use the
[service gateway and that consumer's permissions](../cli/src/safeyolo/agent_context/skills/safeyolo/references/web-services.md#share-with-other-agents-through-the-gateway).
These paths can coexist; direct publication grants no service access.

```sh
safeyolo agent publish work --port 3000 --audience tailnet
safeyolo agent publications work
safeyolo agent unpublish work --port 3000 --audience tailnet
```

The publication reports the selected agent, guest port, audience, URL and a
separate unlock code. Open the URL on the intended device and enter that code.
`local` is reachable from the SafeYOLO host's browser; `tailnet` uses that host's
existing Tailscale Serve authority and the tailnet's access rules. It creates no
public or Funnel exposure. The app retains its own login, cookies and redirects;
the publication gate does not authenticate you to the app. HTTP streaming and
WebSocket connections use the same bound guest-port transport.

No desktop or graphical packages are needed. The default lifetime is 15
minutes. Use `--ttl 4h` or `--ttl 3d` to choose a different lifetime. Whole
seconds are also accepted. `--tailnet-port PORT`
selects a different unused HTTPS port when the agent's reserved port is already
occupied. Use the same optional tailnet port when stopping that publication.
Stop, expiry or a changed guest run disconnects its viewers and removes only
its foreground Serve mapping. Other publications and unrelated mappings remain.
Publication grants no outbound network, credential, service or peer-support
access. Keep unlock codes private.

For host-local access, select `--audience local`. If you connect from another
computer, forward the returned host listener through your existing Secure Shell (SSH)
connection as described in the [publication guide](../cli/src/safeyolo/agent_context/skills/safeyolo/references/web-services.md#publish-for-the-operator).
An agent can request its own app's publication with `web.publish`. Review that
request in `safeyolo watch` or `safeyolo approvals show ID`. After approval,
`approvals show ID` recovers the URL and unlock code for that same publication.
Replace `ID` with the request's approval ID. Reading it does not publish again
or extend its lifetime.

An unavailable transport or Serve permission reports the selected target's
missing capability. A generated URL alone does not prove app readiness or
reachability from your device. Check the URL from that device and follow the
reported failure for the same instance and agent.

## Open an agent desktop

Use the host account and instance selected above. The proxy must be running.
The guest needs the desktop packages and noVNC assets from its prepared guest
image. Opening a presentation can start the guest desktop if it is absent.
Opening a presentation does not start the agent.

```sh
safeyolo agent present work
```

Run the same command to repair a failed VNC server or preview bridge. Recovery
reuses a healthy X display and does not reopen or verify its applications.
Restarting the host proxy closes its previews and leaves the guest display
running. A failed preview setup also preserves a pre-existing display.

TigerVNC owns both the X display and its VNC server. If that process exits,
the old application session is lost. Presentation starts a new display and
reports that earlier applications are not restored. With Xvfb and x11vnc,
replacing only x11vnc preserves the X display. An explicit guest-side
`/safeyolo/guest-desktop stop` stops the display and closes its applications.

The command returns a `url` and an `unlock_code`. Open that URL in your browser
and enter the code. Command Centre copies the unlock code and reports whether
macOS accepted the browser open request. Paste the code into the unlock page.
A clipboard or browser failure reports the completed steps and the recovery
action for that agent. The page's header and title identify the instance and
agent from host metadata. Keep the code private. The existing five-minute,
single-use unlock rules still apply.

The desktop appears inside this page. Use the page's full-screen, keyboard,
clipboard and view controls. With **Resize desktop** enabled, a TigerVNC
guest adjusts its resolution to the viewing pane. A guest using Xvfb and
x11vnc scales its existing resolution to fit. The page stays open if the
desktop disconnects.

With the desktop focused, use **Ctrl+Shift+V** to paste host text into the
guest terminal. To copy from the terminal, select the text and press
**Ctrl+Alt+C**. For manual transfer, open **Keyboard and clipboard** and use
**Send to desktop** or **Copy to host**. Once the VNC connection negotiates
UTF-8 clipboard support, both directions preserve Unicode. The preview
waits briefly for that negotiation before pasting Unicode. If support is
still unavailable, the panel keeps the original text. Incoming legacy
clipboard text is flagged before you copy it to the host.

In the guest’s xterm window, press **Ctrl+Shift+↑** to make the text larger or
**Ctrl+Shift+↓** to make it smaller. **Ctrl+right-click** opens xterm’s font menu.
The preview status explains what SafeYOLO observed. **Session and diagnostics**
opens a live, timestamped history; checks also run while that panel is closed. **Copy
diagnostics** copies up to 120 observations. That copy excludes credentials,
unlock codes, cookies, URLs, clipboard text and screen content.

If the desktop service accepts connections but sends no VNC greeting on two
fresh guest-local checks, the page reports a suspected stuck service. Ask your
agent to repair the desktop transport, or run the presentation command again.
A failed guest or runtime inspection remains unknown.
The page does not restart a service or agent, or repair saved agent state.
When the service recovers, the page reconnects without a reload and retains
its diagnostic history. Browser network events and a return to a visible page
trigger fresh checks. A browser's offline hint alone does not disable a working
local preview.

If an approved `desktop.present` action fails its final readiness check, inspect
the saved approval result. `desktop_not_ready` means the status command exited
unsuccessfully. `desktop_readiness_timeout` means the check exceeded eight
seconds. `desktop_readiness_command_failed` means SafeYOLO could not complete
the command. The operator result's diagnostic includes `operator_details` with
the failed phase, command state and available exit or transport status. It
retains at most 4096 bytes from each output stream and reports truncation.
Keep these details private; guest output can contain sensitive data. Agent
responses omit these details. Inspect current state before requesting again.

The page checks both legs of its existing viewer connection with WebSocket
Ping/Pong messages. The replies verify the existing browser-to-SafeYolo and
SafeYOLO-to-guest WebSocket paths. They do not check the relay's existing TCP
connection to VNC or the browser's rendering loop. The checks send no keyboard
or mouse input. They can detect a stalled WebSocket transport
while a separate diagnostic request and a fresh VNC greeting still work. An
active page checks at five-second intervals, with deadlines of 14 seconds for
diagnostics and five seconds for viewer transport status. A covered transport
stall is detected within 45 seconds while the browser runs and the diagnostic
endpoint replies within those deadlines. Sleeping or suspended tabs have no
timer guarantee. Ping/Pong and a VNC greeting do not prove that a guest
application, window manager or screen is responding. A static screen is allowed.

Guest checks use a two-second TCP connection deadline and a three-second total
VNC greeting deadline. The host bounds each guest inspection at eight seconds.
The page bounds viewer asset loading at 20 seconds and a connection handshake
at 20 seconds. A request for desktop credentials or server verification waits
for your input before resuming the handshake deadline. Failed connection
attempts use backoff from one to 30 seconds. After eight failed attempts, use
**Check again** to request fresh checks and retry. **Close viewer** stops that
page's automatic attempts. Confirmed access failure or target replacement also
stops attempts. Reopen the intended presentation to renew access; the page does
not extend access or follow a replacement agent or run.

## Discover supported policy changes

On the owning host, run `safeyolo policy capabilities` for the selected
executable's supported types, scope, lifetime, declared effects, dependencies
and coverage gaps. Use `safeyolo policy capabilities --json` for generated
schemas and authoritative validator references. The definition version covers
the implementation compiled into that executable; it is separate from current
instance permission and readiness.

An ordinary installed agent can use `discover_policy_capabilities` before full
policy disclosure. Its `observe=true` option adds only already authorized
caller-specific observations. Undisclosed or unavailable state remains unknown.
Service tokens and other agents' hidden bindings are absent. Reading discovery
grants no authority. The installed policy-authoring skill describes how to
compose a component, validate its accepted form, assess the actual change,
revise or discuss it and submit through the existing policy owner.

A valid component is not a complete policy or a safety assessment. Existing
support/delegation previews, service validators, policy checks and authorized
application still own the actual change. Current prohibitions do not prevent
an operator-directed proposal to change policy.

## Inspect and decide one request

A network policy with `egress = "prompt"` creates a pending access request.
The fresh policy permits network access by default, so a successful request
will not appear in `pending`. If your agent already has a pending network
request, continue with `safeyolo inspect` below.

For a first example, use `work` to request `http://example.com/`. On the host,
copy the current policy to a candidate in the instance root. This creates or
replaces `access-example.toml`; choose another filename if you need to keep an
existing candidate. The copy retains configured agent identities and settings.

```sh
cp "$HOME/.safeyolo/policy.toml" "$HOME/.safeyolo/access-example.toml"
```

Edit `access-example.toml` with your text editor. Add this destination entry
under the existing `[hosts]` heading, alongside the default `"*"` entry.
If the destination is already present, edit that entry instead of adding it
twice. Keep all other policy entries, including the generated agent identities.
This is the line to insert, not a complete policy:

```toml
"example.com:80" = { egress = "prompt" }
```

This example requests human approval at `example.com` port 80 for agents in
this instance. It is a policy choice for the fresh example, not an installation
requirement. Each resulting approval still grants access only to its requesting
agent. In an existing instance, agent-specific overrides take precedence; use
[per-agent policy](installation.md#check-show-and-apply) when you want a
different rule for one agent.

Check and apply the candidate on the host. Applying it replaces the saved
policy and activates it in this running instance.

```sh
safeyolo policy check "$HOME/.safeyolo/access-example.toml"
safeyolo policy apply "$HOME/.safeyolo/access-example.toml"
safeyolo policy show
```

Check reports `Policy is valid`. Apply returns `status: active`; show lets you
verify the effective `work` host entry. If activation fails or saved and active
state differ, use [policy recovery](installation.md#check-show-and-apply)
before continuing.

Now switch to the **guest shell for `work`** from setup. The following command
uses that guest's existing proxy route and makes a Hypertext Transfer Protocol
(HTTP) request without credentials:

```sh
curl --proxy "$HTTP_PROXY" -i http://example.com/
```

Expect HTTP 428 and `type: egress_approval_required`. The request is waiting
for your decision. Other 428 responses can have different causes; read the
reported type before treating one as a network approval.

Return to the **second host terminal** with the instance selection above:

```sh
safeyolo inspect
```

Inspect lists configured agent names and their durable IDs. Type `select work`
at `inspect>`; for an existing installation, use a name from that list instead.
`Workflow: instance agents` means all configured agents in this instance.
The banner repeats the instance ID and selected agent on each prompt:

```text
Instance: sy-… | Workflow: instance agents | Agent: work
inspect>
```

Type these inputs at the inspect prompt, not in your host shell:

```text
state
pending
```

`state` reads the live agent inventory. `pending` lists requests for this agent,
including each `request_id`, summary and target. An empty list means there is
no pending item for the selection. Choose the request for `example.com:80`.
Replace `REQUEST_ID` below with its full `request_id` from `pending`:

```text
approval REQUEST_ID
```

A representative network approval display follows. The IDs are abbreviated
here; use the complete IDs from your own session.

```text
Request: req-…
Status: pending
SafeYolo effect: Allow reusable network access for work (ag-…) to example.com port 80 until explicitly removed.
```

Read the effect before deciding. Approval permits future requests by this
agent to that host and port until you remove the permission. It is not limited
to one HTTP request and does not grant credential permission. If the scope is
unclear, type `explain REQUEST_ID` with the same full ID. SafeYOLO shows the
recorded facts, why the request stopped, the offered grant, important non-grants
and unknown scope. Explanation records an audit event and leaves the approval
unchanged. Raw paths, queries and contract values are omitted because they can
contain secrets. Agent prose does not supply trusted facts or establish need.

For numbered selection, type `review`, choose a request, then type `e` to
explain it. You can still approve or reject that same request. For gateway
routes, `explain remembered` selects and explains that offered option; a later
`approve` uses the selected option. The default route option is `once`.
Credential grants change persistent policy shared by all agents in the instance.
Service access can require a displayed credential option.

In a host shell, `safeyolo approvals explain REQUEST_ID --option OPTION_ID`
explains a displayed option; omit `--option` for the default. Add `--json` for
structured evidence. `safeyolo approvals show REQUEST_ID --json` provides the
full canonical record under the same operator permissions. Existing traffic
views and the [approval troubleshooting graph](../cli/src/safeyolo/agent_context/skills/safeyolo/references/graph/triage-approval-required.yaml)
provide deeper diagnostics; explanation does not require traffic recording.

An approval with type `policy_snapshot` permits disclosure of one complete
authored local policy snapshot. Inspect its requester/run, instance, source
revisions, saved/active status and redaction fields before deciding. In the host
account that owns the selected instance, use the returned approval ID:

```sh
safeyolo approvals show APPROVAL_ID --json
safeyolo approvals explain APPROVAL_ID --option snapshot --json
safeyolo approvals approve APPROVAL_ID --option snapshot --json
```

Use `approvals reject` to decline. Approval returns the fixed snapshot to its
original current requester through installed guest tools. It changes no
enforcement policy and grants no application authority. A stale source or
requester cannot be approved for different bytes. See
[full policy snapshots](policy-snapshots.md) for source identity, preservation
markers, retention and result reconciliation.

An approval with type `policy_change` is a separate human decision to save and
activate an immutable agent-authored candidate. Inspect its trusted assessment,
complete redacted source diff and current saved/active basis with
`approvals show APPROVAL_ID` or `approvals explain APPROVAL_ID --option apply`.
Approve only that exact content with `approvals approve APPROVAL_ID --option
apply`, or decline with `approvals reject`. An agent delegation cannot decide
it. After a lost reply, read the same canonical approval before retrying.
`policy restore APPROVAL_ID --operation-id req-ID` prepares a separate restore
review against the current base. See [exact policy adoption](policy-adoption.md)
for stale recovery, durable result readback, retention and restore limits.

If the scope is what you intend, type the following input at `inspect>` with
the same full ID:

```text
approve REQUEST_ID
```

Expect `Status: approved`. To refuse the request instead, use
`reject REQUEST_ID`; expect `Status: rejected`. Rejection records the decision
without adding a deny rule. Exit the viewer with `quit`.

After approval, return to **`work`'s guest shell** and repeat the curl command.
The network approval should no longer block that destination. The site's
response is separate from SafeYOLO's decision; an upstream error is not an
approval failure. After rejection, the permission remains unchanged.

To remove the example's grant later, edit a copy of the current policy and set
the `work` grant for `example.com:80` to your intended `prompt` or `deny` value,
then check and apply it. The resolver saves this agent-specific grant in
`agents`, separately from the instance-wide `hosts` entry. Use the current
policy so you retain decisions made since setup.
See [policy configuration](installation.md#check-show-and-apply).

## Follow live HTTP traffic

On the operator host, run the following command and then generate traffic in the
`work` sandbox. Omit `--agent work` to follow all agents. The command starts
with new observations. It also shows subsequent observations from exchanges
already in progress. Ordinary proxied HTTP and HTTPS requests need no
TestContext or packet capture configuration.

```sh
safeyolo traffic follow --agent work
```

Each request line (`>`) shows the method and URL. Each response line (`<`)
shows the status when the proxy observes the response headers. Both carry the
agent, UTC timestamp and request ID so you can match overlapping exchanges.

Add `--headers` for header pairs and `--body` for incremental body chunks.
You can use either option on its own. Headers include repeated fields. Body
chunks contain the observed HTTP payload bytes with any content encoding still
applied. The terminal escapes control characters and shows binary chunks in
base64. A long-lived server-sent events (SSE) response can show its first bytes
while the connection is still open. Ctrl-C ends the command.

### Select harness headers with jq

Run these pipelines on the operator host with `jq` installed. Substitute the
agent and provider hostname used by your harness. The `--json` stream emits one
object per line. Request records carry a `host` without the port and an array
of `[name, value]` pairs when headers are selected. Match host and header names
case-insensitively. `--unbuffered` makes jq flush each match immediately.

**Print the Codex beta feature header for requests to ChatGPT.** Codex uses
`x-codex-beta-features` for feature keys enabled in the session. These values
describe what the client advertises. Establishing a server-side experiment
assignment requires separate evidence. [Codex client source](https://github.com/openai/codex/blob/a4f5ee362b77f5d11d0ddd4a82d408f2d8fe08dc/codex-rs/core/src/client.rs#L3012-L3035)

```sh
safeyolo traffic follow --agent work --headers --json |
  jq --unbuffered -r --arg host chatgpt.com '
    select(.event == "request" and ((.host // "") | ascii_downcase) == $host)
    | .id as $id | .headers[]
    | select((.[0] | ascii_downcase) == "x-codex-beta-features")
    | [$id, .[1]] | @tsv'
```

**Print one Anthropic beta per line.** The `anthropic-beta` request header can
contain multiple feature names. This handles repeated header fields and
comma-separated values. For example, a request can advertise
`interleaved-thinking-2025-05-14`. [Anthropic beta headers](https://platform.claude.com/docs/en/api/beta-headers) · [Extended thinking](https://platform.claude.com/docs/en/build-with-claude/extended-thinking)

```sh
safeyolo traffic follow --agent work --headers --json |
  jq --unbuffered -r --arg host api.anthropic.com '
    select(.event == "request" and ((.host // "") | ascii_downcase) == $host)
    | .headers[] | select((.[0] | ascii_downcase) == "anthropic-beta")
    | .[1] | split(",")[] | gsub("^\\s+|\\s+$"; "") | select(length > 0)'
```

**Identify Codex requests advertising its WebSocket protocol beta.** Codex
uses `OpenAI-Beta: responses_websockets=2026-02-06` on its Responses WebSocket
handshake. Set the hostname to the one your client uses. [Codex handshake source](https://github.com/openai/codex/blob/a4f5ee362b77f5d11d0ddd4a82d408f2d8fe08dc/codex-rs/core/src/client.rs#L1725-L1750)

```sh
safeyolo traffic follow --agent work --headers --json |
  jq --unbuffered -c --arg host chatgpt.com '
    select(.event == "request" and ((.host // "") | ascii_downcase) == $host)
    | select(any(.headers[]; (.[0] | ascii_downcase) == "openai-beta"
                 and .[1] == "responses_websockets=2026-02-06"))
    | {agent, id, url}'
```

Body records carry `side` (`request` or `response`) and `data_base64`. Chunks
can split a text character or an SSE record. A `gap` record gives the number
of matching events lost when a subscriber fell behind. A disconnect ends the
command with a diagnostic. The header filters above select request records only.

## Read traffic and save evidence

For externally generated traffic, the source prototype can bind a named TCP
HTTP proxy to an existing agent's policy and evidence partition. Configure and
remove the binding on the host. Read its actual address and lifecycle from the
proxy readiness file. Follow the [external-ingress procedure and limits](networking-vsock-uds.md#operator-bound-external-ingress-prototype).
External provenance does not claim that the selected sandbox initiated the
traffic. Existing capture and content-retention settings still apply.

In inspect with an agent selected, `traffic` lists its HTTP exchanges, called
flows. `traffic ~c 428` selects flows with response code 428. Copy a full flow
`id` from the result and replace `FLOW_ID` before entering these inputs:

```text
show FLOW_ID
body FLOW_ID response
logs
```

`show` opens the exchange; `body` reads its retained bytes. Bodies include
exact `data_base64` bytes and `text` when the bytes are UTF-8. JavaScript Object Notation (JSON) output escapes terminal controls. Missing or pruned bytes retain their availability and
reason fields. `logs` reads the configured host-local audit file, or explicitly selected files with `--file`.

For scripts or a terminal without interactive input, direct commands carry
their own agent selection. Use the actual name from `status`; these examples
use `work` and return JSON:

```sh
safeyolo traffic list --agent work --filter '~c 200' --json
safeyolo approvals list --agent work --json
```

Interactive selection and another viewer's filter cannot change these explicit
targets. `traffic show`, `body`, `websocket` and `message` open an exchange,
HTTP body, WebSocket transcript or message body. `message` accepts `--offset`
for subsequent 64 KiB pages and reports `offset`, `total_size` and `end`.

To save a response, replace `FLOW_ID` with the full `id` from `traffic list`.
Run on the host in the directory where you want the file. A complete successful
download replaces `response.raw`; a failed download preserves an existing file.

```sh
safeyolo traffic export FLOW_ID raw_response response.raw --agent work
```

All seven export formats are supported:

| Format | Use |
| --- | --- |
| `raw`, `raw_request`, `raw_response` | Reconstructed HTTP observations and retained bytes. Combined raw can include WebSocket payloads. |
| `curl`, `httpie` | Saved request commands for inspection. SafeYOLO never executes them. |
| `har`, `zhar` | HTTP archives for other tools; zhar uses zlib compression. |

A flow pruned before the byte read returns unavailable. Retention and exporter
limits are described in [live traffic inspection](DEVELOPERS.md#live-traffic-inspection).

### Read current observation measurements

On the host account that owns the selected installed instance, keep the proxy
and its authenticated administrative application programming interface (Admin API)
running. The native command-line interface (CLI) uses that instance's
configuration and operator token. These commands read existing metadata and do
not enable payload capture, content storage, files or capture listeners:

```sh
safeyolo observations
safeyolo observations --details
safeyolo observations --json
```

For another installed instance, put `--instance-dir /path/to/instance` or
`--config /path/to/selected.toml` before `observations`. The detailed report names
the durable instance and process runtime. JSON also identifies the selected
configuration in `source`. The CLI
checks the returned instance against the selected installation's identity.
JSON preserves the existing stats owner's values under `observations`;
`source` identifies their owner and effective queue, payload and capture state.

The ordinary report shows request and connection counts and recorded loss ranges.
`--details` shows capture availability, all counters and transport histograms.
The measurements aggregate all agents, requests and connections in that runtime.
They are not evidence about an individual retained connection or request.
Reload preserves counters, namespace and effective observation settings.
Restart changes `runtime_id` and resets counters. To check a namespace found
with `logs list`, replace `INSTANCE_ID` and `RUNTIME_ID` with its exact values:

```sh
safeyolo observations --instance INSTANCE_ID --runtime RUNTIME_ID --json
```

A different runtime, missing identity, unavailable Admin API or absent
measurement data returns an error, not a zero report. Identity and measurements
come from one authenticated response, so a restart cannot attach one process's
identity to another process's counters. A terminated response fails. The report
describes the responding process at acquisition; it does not guarantee that
the process remains running afterward or retrieve historical aggregates.

Attempted observations, canonical admission loss, delivered consumer metadata
and individual sink loss have different counters. A zero sink counter does not
prove delivery or availability; check the detailed report or JSON `source` for
capture and subscription state. Empty `payload_layers` means metadata-only observation. Wire acquisition
and interface/filter loss have their separate scope. Fixed behaviour series
show counters and cumulative finite histogram buckets, counts and sums.
Counters are sampled as traffic continues; canonical processing can lag
attempted observations.
See [observation counter meanings and limits](native-observations.md#configuration-and-operational-state).

### Follow local NSM evidence

On the host, Network Security Monitoring (NSM) pivots read the configured local
audit JSONL file. The running proxy and its Admin API need not be available.
Start with `logs list` to discover the retained instance/runtime namespaces and
agent context. Then narrow the listing with `--instance`, `--runtime` and
`--agent` as needed. Each entry shows connection/request references, indicator
metadata, event IDs and physical source locations. Replace `INSTANCE_ID`,
`RUNTIME_ID`, `REQUEST_ID` and `CONNECTION_ID` below with exact listed values.
Use the recorded agent name; these examples select `work`.

```sh
safeyolo logs list --lines 1000
safeyolo logs list --instance INSTANCE_ID --runtime RUNTIME_ID --agent work --lines 1000 --json
safeyolo logs request REQUEST_ID --instance INSTANCE_ID --runtime RUNTIME_ID --agent work --lines 1000
safeyolo logs connection CONNECTION_ID --instance INSTANCE_ID --runtime RUNTIME_ID --agent work --lines 1000 --json
```

To distinguish successive supervised sandbox runs of the same agent, read the
listing's `sandbox_run` and `run_context`. A `recorded` binding contains the
host-owned agent name, agent identity and sandbox run ID captured at ingress.
Replace `RUN_ID` below with that exact `sandbox_run.run_id`, and use the same
namespace, agent and window as the listing:

```sh
safeyolo logs list --instance INSTANCE_ID --runtime RUNTIME_ID --agent work --sandbox-run RUN_ID --lines 1000 --json
safeyolo logs request REQUEST_ID --instance INSTANCE_ID --runtime RUNTIME_ID --agent work --sandbox-run RUN_ID --lines 1000
safeyolo logs connection CONNECTION_ID --instance INSTANCE_ID --runtime RUNTIME_ID --agent work --sandbox-run RUN_ID --lines 1000 --json
```

The same `--sandbox-run` option works with repeated offline `--file` inputs.
Without this option, pivots keep their existing selection and distinguish each
record's run context. Run selection never matches missing context or borrows
support from another run with reused local IDs. Conflict detection precedes run
selection. Namespace counts describe the searched namespace before run selection.
Source or novelty references into another run remain inspectable with unavailable
support. `unavailable` includes standalone traffic and ingress without host-run
authority. `unknown` attribution and `conflicting` claims remain separate from
recorded context. Run-unavailable records can still support their existing
run-unavailable relationships.

A retained run can be stopped or replaced while its evidence remains readable.
Late connection events retain the original ingress binding. This is historical
provenance, not a liveness check or renewed permission. A sandbox run ID is not
the proxy runtime ID, host launch/terminal ID or coding task. The view does not
identify an executable or process. Request claims, filenames and current host
files cannot supply missing historical run context. File/schema validation does
not authenticate these claims.

To inspect admission or credential handling, select the request reference from a
scoped `security.network_guard`, guard evaluation, `security.credential_guard`
or gateway entry. The request pivot shows the original decision or evaluation
beside retained flow, connection and indication records. Each record retains its
source file and physical line. Use a listed connection reference to inspect
decisions for the requests whose flows name that connection. The same workflow
works with the explicit files below, including decisions and transport evidence
retained in separate files.

Decision links require the same instance, runtime, resolved agent, request and
recorded client connection. Guard evaluations show their existing `outcome`,
`pdp` or `evaluations`; they do not imply credential detection. A denied request
may have only ingress evidence and no upstream flow. Read an unavailable link
as missing support in this search. An allow or credential-injection event does
not establish upstream delivery, model receipt or compromise. Approval IDs are
not traffic join keys. Unscoped events cannot acquire scope from a
matching request ID. See the [scoped request contract](nsm-events.md#scoped-request-decisions)
for supported events and evidence limits.

For offline inspection on a machine with the native `safeyolo` CLI, copy retained
native audit JSONL files from your owned instances through your existing trusted
operational route. In a local directory containing those files, replace
`instance-a.jsonl` and `instance-a-earlier.jsonl` below with the selected paths.
Start with the listing, then use the exact instance, runtime, request and agent
values it shows. The CLI needs normal filesystem read access. File mode needs no
installed proxy, config, credentials or Admin API. It does not acquire remote
logs. These commands read the files without modifying them:

```sh
safeyolo logs list --file instance-a.jsonl --file instance-a-earlier.jsonl --lines 1000
safeyolo logs request REQUEST_ID --instance INSTANCE_ID --runtime RUNTIME_ID --agent work --file instance-a.jsonl --file instance-a-earlier.jsonl --lines 1000
safeyolo logs connection CONNECTION_ID --instance INSTANCE_ID --runtime RUNTIME_ID --agent work --file instance-a.jsonl --file instance-a-earlier.jsonl --lines 1000 --json
```

To follow those audit records into an existing capture, select a current classic
`pcap:compat` file produced by your instance. On the host or offline machine,
use the same audit selection and namespace. Replace `capture.pcap` with the
readable capture path and the IDs with the values from `logs list`:

```sh
safeyolo logs connection CONNECTION_ID --instance INSTANCE_ID --runtime RUNTIME_ID --agent work --file instance-a.jsonl --capture capture.pcap --lines 1000 --json
safeyolo logs request REQUEST_ID --instance INSTANCE_ID --runtime RUNTIME_ID --agent work --file instance-a.jsonl --capture capture.pcap --lines 1000
```

Ordinary log listings and pivots summarize retained events, run context and
available or unavailable links. They preserve source locations, investigation
warnings and the searched window's limits. A guard evaluation describes one
stage; it does not establish final authorization or a granted permission.
Select `--json` on ordinary logs or pivots for complete original records,
attribution, correlations and capture metadata. `logs list --json` provides
complete listing metadata and references for navigation.

The structured `capture` result shows matching observation metadata, its supporting audit
lines, and the capture packet number and byte offset. Packet numbers start at
one; offsets point to the PCAP packet header. The connection view requires the
recorded connection and agent attribution in the selected instance/runtime.
The request view selects observations with that recorded request ID and follows
one level of their retained input ancestry. Lower-layer ancestry can be shared
by several requests or include parser read-ahead. It does not identify exclusive
request bytes. Missing lineage stays unavailable; retained lineage references
describe partial support, not complete coverage.

For a prompt exposure, `source_transport.behaviour` and
`model_transport.behaviour` also summarize the exact source/model connections.
Groups separate each connection, observation point, layer and direction. Each
group reports retained chunk counts, observed-byte sums and minimum/maximum
chunk sizes. `retained_inter_chunk_intervals_ns` reports the count, sum and
range of intervals between retained chunks in nanoseconds. `chunks` preserves
observation IDs, measured lengths, stream offsets, timestamps, clock resolutions,
packet/byte offsets and audit references. The first chunk has no prior interval.
Reversed observation order or decreasing monotonic time leaves the interval null.
Unknown clock resolution remains null without discarding same-runtime durations.
Known lengths supply byte sums and ranges; `chunks_with_observed_length` counts
those chunks. Intervals can span missing chunks. A model-request query includes its
source connection's measurements when the exact source/flow evidence resolves.
These are descriptive connection-wide measurements. They can include other
requests and shared input/read-ahead. They do not establish exclusive request
bytes, anomaly scores or causal timing. Do not add layers as application bytes.
Wire-packet segmentation is excluded, as in the fixed stream behaviour metrics.

The reader scans the capture to its current end, keeping at most `--lines`
matching connection observations across the selected and correlated source/model
connections together, and `--lines` runtime loss records. Omitted
records are counted. Loss ranges identify the runtime; they do not identify
which connection or request lost evidence. Wrong namespaces, connections or
recorded agent attribution cannot supply matching observations. Request IDs
constrain direct request observations; they do not restrict the connection-wide
behaviour summary. Missing
captures and unsupported formats leave capture evidence unavailable while the
audit view remains usable. Malformed or truncated captures can leave a partial
prefix with a scan reason. Reaching end of file without a loss record does not
prove that capture evidence is complete.

This command reads metadata from the existing reconstructed compatibility
representation. Synthetic addresses, TCP headers and checksums are not measured
wire behaviour. It returns no payload and does not enable capture or change
retention. It does not recover process, executable or coding-task provenance.
Sandbox-run context comes from the selected audit records; capture metadata does
not supply a new run binding. File selection and validation do not authenticate
the producer. See [native capture controls](native-observations.md) for capture
configuration and content-retention limits. Portable PCAPNG output remains a
separate outcome.

The listing groups records by instance/runtime, envelope agent name, recorded
attribution and sandbox run binding. `resolved_agent` requires resolved
attribution whose evidence owner and trusted transport identity both match
that agent. `unknown` includes missing,
unavailable or inconsistent attribution, even when an agent name is present.
`conflicting` identifies incompatible event copies or transport/request owners.
These groups stay separate. Selecting `--agent` filters recorded names; it does
not resolve unknown attribution. No task, executable or live-agent identity is
inferred. A connection's recorded state is historical evidence, not a liveness
check.

References in the listing are recorded keys, including source and novelty
references whose supporting records may be unavailable. Use a connection or
request pivot with the same namespace, agent, input files and window to inspect
those records and link availability. An indicator without a connection/request
reference still has its event ID, metadata and source locations. The listing
adds no relationship verdict. Ordinary output uses JSON escaping for exact IDs,
paths and text, including terminal controls; decode those escapes when supplying
CLI arguments. JSON output preserves the same values.

`logs list` defaults to the last 100 selected-agent rows per input, before
namespace selection. Increase `--lines` to search a larger retained window.
Input reports show rows read, retained physical line ranges and selected-agent
rows omitted by the window. Listing counts describe retained distinct NSM
records, duplicate copies and conflicts, not lifetime traffic. Non-NSM retained
rows are counted as input copies and excluded from discovery. Ordinary control
records and `ops.audit_validation_failed` diagnostics remain visible with plain
`logs --json`; they cannot create NSM namespace, agent or run choices. An empty listing means no matching NSM evidence
in the searched window, not that no agent or traffic existed.

Repeat `--file` for each selected input, including files from several instances.
Only records in the requested instance/runtime and selected agent can supply
support. Source, flow, connection and novelty records can resolve across selected
files in the same namespace. Without `--file`, the configured single-file
workflow above keeps its existing behavior.

Provenance depends on your source selection and the original trusted producer.
Schema validation does not authenticate a file or its claims. The CLI does not
infer identity from a filename. File argument order and wall timestamps do not
establish a global chronological order.

In file-mode pivot output, `inputs` maps each input number to its supplied path
and read/window counts. A line reference such as `{"input":2,"line":7}` means
physical line 7 of input 2. Each displayed record has `locations` for all retained
copies, including repeated input arguments and overlapping exports. Equal parsed
records share one evidence record even if JSON spacing or key order differs.
Copies do not count as independent support. Within the retained windows,
conflicting copies with the same event ID in a namespace, or conflicting connection/request owners within an
agent, remain inspectable but cannot support a join. Records identify that
conflict; links remain unavailable and correlations remain partial or unavailable.
The original parsed records and input bytes are preserved.

The pivot shows related `network.connection`, `traffic.flow` and
`security.indicator` records, plus available supporting records. The output
retains source timestamps, event IDs, attribution and details. Each link names
its source field, scoped IDs, availability and matching physical file lines.
Novelty links require the recorded connection and event ID. A prompt exposure
source requires a response indication with its recorded request ID, connection
ID and evidence hash. Copy a linked connection or request ID into the same
command to continue. Supporting links are followed once; the command does not
recursively traverse history.

When investigating a `prompt_injection_exposure` indication, use its envelope
`request_id` in `logs request` as above. Both ordinary and JSON output include
the same prompt exposure correlation:

1. Inspect `source.record_lines` for the exact response indication named by
   the exposure's source request, connection, direction, host and hash.
2. Follow `source_transport` and `model_transport` to their flow and connection
   lines. These labels distinguish the fetched source from the authenticated
   model request. Each novelty entry identifies the client or server connection
   it concerns, its original indicator, exact supporting event links and reason.
3. Look for `Investigation warning` in ordinary output, or
   `correlations[].warning.status: investigate` in JSON. The reason combines
   exact response-source exposure with the actual novelty fact on a named
   source/model client or server connection. Follow `warning.supported_novelty`
   to that transport's original indicator and current/previous/client support
   lines. Exposure alone, novelty alone, routine policy/credential activity and
   chunk measurements do not establish this combined warning.
4. Read the overall `linked`, `partial` or `unavailable` status together with
   the individual support statuses. Increase `--lines` if required evidence is
   outside the current window. The original exposure remains visible when
   support is missing; no available novelty is not a clean verdict.

The warning uses the same configured audit file or selected `--file` inputs as
the pivot. A supported warning can remain visible with a `partial` relationship
when additional context is missing. `--capture` adds retained measurements and
observation/packet/offset references when available; capture is optional.
Missing or conflicting essential source or novelty support leaves the warning
`unavailable`. A recorded sandbox run must match when present, but standalone
traffic does not need a run.

Connection-wide novelty can predate or serve several requests, including both
exchanges. The correlation does not claim novelty unique to this request,
malicious intent, model receipt or causal compromise. Legitimate quotation or
text reuse can produce the underlying prompt signals. See the
[correlation meaning and limits](nsm-events.md) for the exact join rules.

Both namespace options are required. Local IDs from another instance or restart
cannot join. `--agent` filters rows before links are resolved. All current audit
families use `schema_version: 2`. Earlier generations, unversioned JSON and
invalid current records fail explicitly. Unscoped current records cannot supply
either side of an NSM link. No selected input is migrated or changed.

For audit records, `--lines` retains the last selected-agent rows before namespace and
pivot selection; its default is 100 **per input audit file**. Total retention is at most
the number of inputs times `--lines`, before duplicate removal. Read and omitted
counts include all input copies; unique, duplicate and conflicting namespace
counts describe the selected pivot search. Each input reports its physical line
range and total rows read. All related and supporting records in the retained
windows are displayed; there is no additional output limit. Increase `--lines`
to widen each window. The limit does not bound bytes read: the audit reader validates
every audit row to end of file, including
rows outside the window or agent selection. A malformed, unsupported or
unreadable selected audit file aborts the command with its input number and a
diagnostic that omits its path and event data. No partial result is returned as
a complete search.

Only the configured audit file or the explicitly selected audit files are searched. There
is no directory discovery or rotation watcher. Unselected rotations, queued
writes, dropped events and earlier evidence outside the windows can leave links
unavailable. An unavailable link is not proof that nothing occurred. The view
does not drain the running writer, reconstruct missing records, change audit
files or fetch retained bodies. Use the existing `traffic` commands to inspect
content that policy retained in the FlowStore; a request ID is not a FlowStore
numeric row ID. See [NSM contracts and evidence limits](nsm-events.md).

To return to an existing agent terminal, use `attach` in inspect. It requires
a running, attachable command. A missing terminal produces an error and keeps
your selection; attach does not launch another command. Returning from the
terminal or using `back` also keeps the selected agent.

## Approve diagnostic evidence

An agent can request local audit records, selected Coordination (Coord) room
history/membership/recipient attention, runtime observations and selected
unattributed health categories. The normal pending approval shows the owning
instance, requester, durable subjects, independent sources, history and lifetime.
It grants observation only. It does not add room send rights, guest
administration, lifecycle actions, policy mutation or an Admin credential.

On the owning host, use `safeyolo watch` or
`safeyolo approvals show APPROVAL_ID`. Inspect the fixed selection before
`safeyolo approvals approve APPROVAL_ID --option diagnostics` or
`safeyolo approvals reject APPROVAL_ID`. Agent reasons remain untrusted context.
The agent reads the canonical decision and uses normal diagnostic tools;
the operator does not copy logs or construct log-processing commands.

To narrow a pending request, prepare a local JSON selection file with
`expected_authority_digest` from the current approval,
`expected_selection_revision` (null before the first narrowing), retained
`subject_ids`, a narrower typed `scope`, and `expires_at`. Use the original
scope's field names. Narrowing cannot add subjects, sources, historical reach,
runs, future access or lifetime. On that host, run:

```sh
safeyolo approvals narrow-diagnostics APPROVAL_ID --file SELECTION.json
safeyolo approvals show APPROVAL_ID
```

The first command saves a fixed preview in the same canonical pending record.
It does not grant access. Inspect the returned scope before approving. After
approval, use the existing `support grants`, `support preview`, `support apply`
and `support revoke` commands to inspect, narrow or revoke the named grant.
Those commands retain their current-revision and acknowledgment checks.

Historical reach is independent of access lifetime. A fixed snapshot freezes
one bounded collection; temporary access ends at its selected expiry; standing
access lasts until changed or revoked. Future records require an explicit
selection. Each read/page checks current authority. Private collections retain
at most 2000 rows / 4 MiB for seven days and are removed on later diagnostic
use. Snapshot loss or expiry is reported rather than silently recollected.
Name-only audit history cannot establish durable ownership. Current runtime
and membership observations do not reconstruct history. Selected attention can
include a timestamped recipient supervisor cursor. This recipient-writable
checkpoint does not prove liveness or application consumption; unavailable
checkpoints remain explicit. Already disclosed bytes
cannot be recalled. See the [agent interface](../cli/src/safeyolo/agent_context/skills/safeyolo/references/agent-api.md#approved-diagnostic-evidence)
for source permissions, filters and completeness limits.

## Inspect a pending approval

When a request needs approval, SafeYOLO gives it an `approval_id` that starts
with `apr-`. Each traffic attempt also has its own `request_id`. Equivalent
retries share the pending approval. A changed method, destination, resource,
credential binding or offered scope gets a new approval.

On the host, run `safeyolo watch` in a terminal for live review. The heading
identifies the selected instance configuration. Choose a displayed request
number to read its agent, action, destination, effects, scope and offered
options. Use `approve [OPTION]`, `reject`, `explain [OPTION]`, `ask` or `context`
for that request. Approval keeps the existing default option when the approval
offers one. A service request with several credential options asks for an
option ID. The canonical resolver checks current identity, state and options
before applying a decision.

Use `later` or Enter to leave the selected request pending. Use `list` to see
all pending requests, then choose the same number to revisit a deferred request.
Numbers stay assigned to their requests for the session. Resolved numbers are
never reassigned. Arrivals update the list while you type and preserve your
selected request and unfinished input. `q` or Ctrl-C detaches; undecided requests
remain pending. Colour cues have text labels; use `--no-color` to disable colour.

Attachment and reconnect read current canonical pending state. The host repairs
missed state notifications within five seconds while state and connections are
healthy. Stream gaps, failed reads and stale views remain visible. A successful
refresh identifies the recovered current set. Recovery does not replay resolved,
cancelled or expired historical requests as pending. An uncertain decision is
reconciled without automatically retrying it. Select the request again to inspect
its current outcome before deciding again. Unsupported request types stay
visible with an explicit inspection command; watch does not apply a generic approval.

For a snapshot, use `safeyolo watch --once`. `--json`, `--no-interactive`, or
redirected input or output keep the observer interface without prompts.
`--jsonl FILE` reads recorded signal metadata and fetches its exact immutable
revisions; it does not reconstruct current pending approvals.

The explicit approval commands remain available. Use your configured agent name
in place of `work`. Copy `APPROVAL_ID` from the pending list. These commands leave
the approval pending:

```sh
safeyolo approvals list --agent work
safeyolo approvals show APPROVAL_ID --agent work
safeyolo approvals explain APPROVAL_ID --agent work
```

The normal views retain the applicable SafeYOLO assessment, reviewed guidance,
option IDs, effects, lifetime, uncertainty and recorded outcome. Command Centre
shows the same canonical decision facts. Agent-provided reasons remain separate,
untrusted context. Use `--json` for the structured record. Explanation grants
no permission; a decision still checks current authority.

You can inspect traffic, logs and the approval again before deciding. The
approval retains its original authority and options. Expect `status: pending`
after inspection. Agent prose and Helper reasons cannot change that authority.

To ask the requesting agent why the operation helps its task, keep the same
approval ID and run these commands on the host:

```sh
safeyolo approvals ask APPROVAL_ID --agent work
safeyolo approvals context APPROVAL_ID --agent work
```

`ask` stores a fixed question and sends it to the existing `work-agent` Coord
room. The agent must receive that room's attention to answer automatically.
Factory preparation already supplies the private agent room and membership.
For an individual agent, start Coord with `safeyolo coord start`. If its room
does not exist, create it with `safeyolo coord room create work-agent`, then
grant receipt with `safeyolo coord grant work-agent work receive`. These are
host commands. They do not grant network, credential or service access.

In `inspect`, use `ask APPROVAL_ID` and `context APPROVAL_ID`. In the numbered
`review` interface, use `a` to ask and `c` to read the reply. You can still use
`e` for the separate SafeYOLO explanation, then approve or reject the same
request. Context does not select or change an approval option.

Every reply appears under **Agent-provided context — UNTRUSTED**, with the
requesting agent's name and durable ID. Its task, reason, next step and fallback
are agent claims. SafeYOLO does not verify those claims or use them to change
the fixed authority. Each field is limited to 2048 UTF-8 bytes. Plain terminal
output quotes and escapes the text and shows at most 512 characters per field.
Use `--json` to read the complete bounded response; Unicode and terminal controls
remain escaped. The question does not ask the agent to supply security wording.

The reply deadline is 120 seconds. `waiting`, `timed_out`, unavailable delivery,
or an agent that is busy or offline does not approve, reject or expire the
approval. Approve/reject remains available. Repeating `ask` while a question is
open reads that exchange without resending it. After a timeout, an explicit
`ask` sends a new question for the same approval. An old or duplicate response
cannot replace a recorded reply. An uncertain delivery is shown as `unknown`;
SafeYOLO does not automatically resend it. The agent can also read its question
through the [approval-context Agent API](../cli/src/safeyolo/agent_context/skills/safeyolo/references/agent-api.md#approval-context).

Context has its own stored record and audit events,
`admin.approval_context_requested` and `agent.approval_context_responded`.
SafeYOLO explanation and operator-decision events remain separate. If context
storage or audit fails, the command reports the failure. Read `context` before
retrying an uncertain write. Ordinary approval controls remain available.

Read the stated effect before deciding. Network approval changes the existing
agent-specific host/port policy until removed. Credential approval changes the
existing shared fingerprint/destination policy for all current and future
agents in the instance. Rejection changes neither policy. Gateway route
approval uses the exact method and path, including case and literal wildcard
characters. Approval defaults to the existing `once` grant. Use
`--option session` or `--option remembered` only when the approval offers that
option. Service access can require an offered `credential:NAME` option. Contract binding saves the
fixed contract values and does not authorize service access by itself.

To decide the selected approval, run one of these host commands:

```sh
safeyolo approvals approve APPROVAL_ID --agent work --json
safeyolo approvals reject APPROVAL_ID --agent work --json
```

The command returns the recorded `approved` or `rejected` result. After approval,
repeat the original request from the agent to use the existing permission.

An approval can have a `pending`, `approved`, `rejected`, `expired` or
`superseded` state. Inspection does not change that state. Expiry or a material
policy, service or identity change prevents approval of old authority. An old
session option expires when the proxy restarts. Other pending authority can
survive restart while its bound inputs remain valid. Known credential expiry
also expires a request bound to that credential. Ordinary network and inline
credential approvals have no added pending timeout.

Policy activation is the boundary specified by the
[policy lifecycle contract](policy-lifecycle.md). Approval views, decisions,
challenges and operator actions use activated authority. An unactivated saved
edit does not change approval eligibility. Deliberate writes still check the
saved document for conflicts and retain receipt recovery. Gateway grant
lookups use the published policy generation and its grant view, with live
reservation and consumption checks. A rejected edit leaves the last working
generation in force. Declared expiry applies at decision time without another
reload. Saving an edit alone does not change approval or gateway authority.

Terminal decisions remain inspectable. Repeating a decision returns its saved
result; it cannot create another grant or change the chosen lifetime. A
successful response still consumes a `once` grant under the existing gateway
rules. The approval record does not restore that consumed grant. If a new request
still needs approval after a terminal decision, it gets a new approval ID.

SafeYOLO keeps pending authority in the instance's host-owned data directory.
Audit events correlate traffic IDs, approval IDs, inspection and decisions.
Audit display text does not supply permission. Historical audit-only requests
remain inspectable; assisted approval needs a new durable request. Missing
approval state fails closed; it is not reconstructed from traffic logs. Direct
policy and service commands remain available for explicit operator changes.
Requests from a listener without a durable agent ID still return 428 and retain
direct policy controls. They cannot create a canonical approval record.

In macOS Command Centre, the approval window shows the same approval ID and
fixed effects. Select an offered option when needed. **Cancel** closes the
window and leaves the request pending. **Deny** records a refusal without adding
a policy deny rule. Reconnect reads the recorded outcome before another decision.

### Extend expiring access

Type `expiry` in interactive `safeyolo watch`, or open **Expiring Access**
for the selected instance in Command Centre. Select the active item, choose
how much time to add, and confirm the displayed expiry. Watch announces when
an item enters its one-hour warning window. Command Centre refreshes the
list while its window is open.

An operator can extend an eligible active delegated grant within its current
delegation bounds. The extension preserves its scope, worker run and delegation.
Revoking that delegation still ends its derived access. The original decision
remains available in approval history. Session-bound items show their end
condition. Items without a finite deadline offer no extension. Active web publications,
desktop previews and test-context declarations also offer renewal. For a test
context, the host extends the declaration used for automatic injection within
the configured TTL limit. An explicit request header has no expiry.

## Recover from a failed operation

If an agent can still respond, describe the failure in its existing chat, for
example “I can’t list SafeYOLO approvals.” When it needs host evidence, the
agent can give you the command to share it. For a running agent named
`adviser`, use `safeyolo troubleshoot adviser`. If the main
CLI fails during startup, run `safeyolo-troubleshoot adviser` in the same shell.
Both commands select the same instance and open the same kind of session. For an
explicit instance, put `--instance-dir PATH` before the command or, with the
direct entry point, before the agent name. If you upgraded an older installation
and the fallback is missing from your PATH, use the executable in the instance's
`bin` directory, for example `~/.safeyolo/bin/safeyolo-troubleshoot adviser`.

Continue the conversation after opening the session. The agent checks again
on your next relevant message. Its SafeYOLO skill runs
`/safeyolo/investigate` in its own sandbox, reads current observations, and
follows relevant references. It can inspect host-observed runtime, recorded
launches, saved support grants, recorded approvals, and retained Coord references
even when Admin is offline. A request ID can also lead to retained audit events
and flow metadata. Check the recorded instance and runtime before correlating
events. Longer histories include continuation references. Captured bodies
appear as sensitive references.

The host binds the session to the selected instance, durable agent ID and
verified sandbox generation. Only that sandbox receives the session files
through its private mounts. Processes that can act inside that sandbox share
its access. Each read is checked before work and before delivery. Press Ctrl-C
to close your session. Restarting or replacing the sandbox ends its access.

Command Centre's agent and approval lists report each read separately. A list
that has not loaded is unknown. A successful empty read says there are no entries
and gives its observation time. A failed read retains any last-observed entries
with a stale qualification and a refresh action. An authenticated Admin API or
healthy live-event connection does not establish a successful inventory read.
Recovery guidance keeps the connected executable, root/configuration and remote
terminal target. If that context is missing, supply it in Connection Settings
or inspect the selected host's installation before retrying.

If a credential operation reports `VAULT_LOCKED`, use the selected instance's
installed CLI on the owning host to run `credentials unlock`, then explicitly
retry that credential operation. Startup and unrelated traffic do not need an
unlocked vault. `VAULT_ABSENT` requires storing a credential first;
`VAULT_UNAVAILABLE` means storage could not be loaded and its unlock state is
unknown. Inspect the reported storage failure; waiting for startup is not a
repair.

If `inspect` reports `inspect requires a terminal`, open it in an interactive
host terminal or use direct commands with `--agent` and `--json`. Inspect
prompt inputs cannot be piped to a noninteractive process.

If a decision reports `decision not confirmed`, do not assume approval or
immediately repeat the mutation. The client already attempts one canonical
read after a lost reply. On the host, replace `REQUEST_ID` with that request's
ID and read it again:

```sh
safeyolo approvals show REQUEST_ID --agent work
```

`approved` or `rejected` is the recorded outcome. If the item is still pending,
restore the connection and read its current scope before deciding. A relevant
policy change or recreated agent can supersede the action; approval returns
409. Expired and superseded IDs remain inspectable. Obtain a new request from
the agent and review its new approval ID.

The Admin API is the host's administrative application programming interface.
If inspect cannot reach it, leave with `quit` and run these commands in the same host terminal. Logs and diagnose use the configured local
files; missing or invalid files produce their own errors.

```sh
safeyolo status
safeyolo logs --agent work --lines 50 --json
safeyolo diagnose --agent work --json
safeyolo agent diagnostics work
```

Diagnosis distinguishes saved policy and last recorded launch from verified
live state. Local evidence does not confirm the active policy or a decision.
For a stopped proxy, inspect the named startup error and
`$HOME/.safeyolo/logs/proxy.log`; repair the named input or occupied
endpoint, then use `safeyolo start` and `safeyolo policy show`. For agent runtime
or shell failures, follow [agent diagnosis and recovery](installation.md#configure-and-use-an-agent).
Keep the selected root and executable when retrying. Direct human decisions
remain usable when an optional assistant's model is unavailable.

If a Linux agent start fails before backend creation, SafeYOLO removes that
attempt's run and listener state after checking its identity and the absence of
sandbox controls. Repair the reported cause, then retry the same start command.
Saved agent configuration, home and guest selection remain available. If the
runtime is `unknown` or rollback fails, inspect `agent diagnostics` for that
agent before retrying. Missing process tokens alone do not authorize cleanup.

For Rust panic backtraces, set `RUST_BACKTRACE=1` in the environment of the host
process that starts the proxy. The setting takes effect at the next proxy start;
changing a shell environment does not change an already running proxy.
Production builds retain source-line information for the proxy package while
keeping release optimization. Dependency frames can lack source lines.
The native launcher appends proxy stdout and stderr to `logs/proxy.log` under
the selected instance root. Keep raw backtraces and core dumps private because
diagnostic data can contain sensitive information. Retain the executable and
its `--version` source/profile identity with any diagnostic capture.
`RUST_BACKTRACE=1` does not enable core dumps or produce a backtrace after
`SIGKILL`. Core capture needs separately configured private storage and limits.

## Optional: inspect a factory

A factory runs agents with approved roles and declared handoffs. It is not
the human operator. To set one up, follow [guided factory setup](factories.md#guided-setup).
It retains the selected instance, contract and role workspaces through approval,
authentication and supervised start. The [explicit commands and recovery
reference](factories.md#fresh-setup-check-approve-and-run) remain available.

After setup, use its configured factory name with
`safeyolo inspect --factory NAME`. For the documented `backlog` example,
`safeyolo inspect --factory backlog` lists only its declared agents. Roles
come from its approved snapshot; live inventory supplies their current state.
An approved snapshot alone does not establish readiness.

## Optional: ask another agent for help

A Helper is a separate agent that reads one selected network request and can
prepare a reason for your decision. The requesting agent is called the Worker
in the shared-approval protocol. Helper cannot approve, reject or grant itself
reads. You can decide directly without using a Helper.

First create a separate agent through [agent setup](installation.md#configure-and-use-an-agent).
Use `adviser` as the new name in those setup commands and select its workspace;
do not recreate the existing `work` agent.
For a model-assisted diagnosis, choose its [host setup script and login](../contrib/HOST_SCRIPT_GUIDE.md#bundled-setups).
Keep its own durable identity and authentication. This example names that agent
`adviser`; replace it with your configured name. Sharing does not launch a model
or send it an instruction. Tell the running assistant which shared request to
investigate through its ordinary terminal or communication channel.

The Helper commands also require a Linux `safeyolo` executable inside that
guest. Ordinary guest staging supplies `safeyolo-guest` and `safeyolo-coord`,
which do not implement these commands. On Ubuntu, you can stage the installed
host executable in the Helper's read-only configuration share. Stop `adviser` first;
these host commands replace `operator-client` in its share and then restart
its configured command:

```sh
safeyolo agent stop adviser
cp "$HOME/.safeyolo/bin/safeyolo" "$HOME/.safeyolo/agents/adviser/config-share/operator-client"
chmod 0755 "$HOME/.safeyolo/agents/adviser/config-share/operator-client"
safeyolo agent start adviser
```

On macOS, the host executable is a macOS executable and cannot run in the Linux guest.
Supply a Linux `safeyolo` built from the selected source for the guest's
architecture through the [Linux bundle build](installation.md#build-a-bundle),
then copy that executable to the same stopped agent's share. A macOS bundle
does not supply this additional Linux executable. Do not copy an Admin API credential
into the guest. The read-only share appears at `/safeyolo` there.

On the host, replace `REQUEST_ID` with a pending ID obtained for `work` above
and grant `adviser` only that request's diagnostic and approval reads:

```sh
safeyolo approvals share REQUEST_ID --agent work --helper adviser
```

Sharing reports whether the Helper session is available or unverified. It
grants no network permission. The [selected-evidence reference](installation.md#selected-evidence-and-network-approvals)
describes the exact read scope, durable identities and withdrawal behavior.

Inside **`adviser`'s guest**, use the staged client with the same full request
ID. Its normal proxy and `/app/agent_token` supply transport and identity:

```sh
/safeyolo/operator-client helper diagnostic REQUEST_ID
/safeyolo/operator-client helper show REQUEST_ID
/safeyolo/operator-client helper prepare REQUEST_ID --reason 'The selected diagnostic identifies the destination needed by the task.'
```

Preparation rereads and submits the canonical typed action. It does not execute
a host command or copy scope from model prose. Back on the **host**, read
`safeyolo approvals show REQUEST_ID --agent work`. The display separates the
trusted effect from the quoted `Helper reason (untrusted text)`. Decide with
`approvals approve` or `approvals reject` for that ID, or return to inspect.
If the model or client fails, the request remains subject to your direct decision.

Installed contributor procedures, including real Helper/client observations,
model failure, ownership and teardown, are in the
[shared-approval test reference](../tests/blackbox/README.md#installed-shared-approval-witness).
