# Run adopted jobs on a schedule

On the host that owns a SafeYolo instance, save an existing trusted job spec
beside its policy file. The spec selects the engine, fixed command, limits and
network access. Scheduling adds no job authority. Jobs receive no Agent API,
Coord credentials, coding client or host-script access.

For the following example, use an instance at `/srv/safeyolo` and an adopted
`report.json` beside its policy file. Create the output directory on that host.
Create the `reports` Coord room if you want room delivery. Save this schedule
as `schedule.json`:

```json
{
  "spec": "report.json",
  "schedule": "0 0 6 * * *",
  "timezone": "Europe/Budapest",
  "window_seconds": 3600,
  "paused": false,
  "results": [
    {"room": "reports", "when": "always"},
    {"file": "/srv/safeyolo/shared/nightly-report.txt", "when": "failure"}
  ]
}
```

Configure the schedule and inspect its status:

```sh
safeyolo --instance-dir /srv/safeyolo job schedule nightly-report configure schedule.json
safeyolo --instance-dir /srv/safeyolo job schedule nightly-report status
```

Configure saves `jobs.nightly-report` in the selected policy. The running proxy
adopts the schedule through native NATS. Saving is separate from adoption;
status reports broker validation or adoption errors. If the proxy is stopped,
nothing runs. A scheduled job starts its selected job backend without starting
an agent or a model session.

The same configuration can be authored directly in the policy:

```toml
[jobs.nightly-report]
spec = "report.json"
schedule = "0 0 6 * * *"
timezone = "Europe/Budapest"
window_seconds = 3600
paused = false

[[jobs.nightly-report.results]]
room = "reports"
when = "always"

[[jobs.nightly-report.results]]
file = "/srv/safeyolo/shared/nightly-report.txt"
when = "failure"
```

Relative spec and output paths resolve beside the policy file. Engine artifact
paths retain their existing resolution beside the job spec. Calendar schedules
require an explicit timezone, as for [worker schedules](worker-lifecycle.md).
Native NATS validates the expression and timezone; SafeYolo does not compute
another calendar. Native interval and one-shot expressions are also supported.
`window_seconds` is optional and positive. It limits how late an occurrence may
start, measured from the broker occurrence time. Job execution retains the
spec's own timeout.

Pause or resume future occurrences with these explicit commands:

```sh
safeyolo --instance-dir /srv/safeyolo job schedule nightly-report pause
safeyolo --instance-dir /srv/safeyolo job schedule nightly-report resume
```

An active job finishes with its captured limits and destinations. Duplicate,
stale and expired occurrences do not start another run. The host retains each
claimed occurrence before execution. After an interrupted executor, it records
the uncertainty and does not replay that occurrence automatically. Inspect the
last run and its destinations before deciding on another effect.

Status shows the saved schedule, broker adoption, the next occurrence advertised
by native NATS, the last run and each destination's delivery result. Before the
broker advertises a current future occurrence, the next occurrence is unknown.
An exhausted one-shot schedule has no further occurrence. Select `--json` for
the complete last-run evidence, including captured streams and their hashes.
All run records remain in the host's Coord store.

Each destination selects `when = "always"` or `when = "failure"`. Failure means
a nonzero exit, timeout, interruption or observation error. Room delivery posts
a host-attributed job summary with the occurrence, outcome, exit status and a
retained output prefix. Captured job text is data; its envelope is not a human
operator direction. Existing room permissions and collaboration scanning apply.
The job itself cannot publish to Coord.

File delivery atomically replaces the selected file with retained stdout followed
by retained stderr, up to the spec's `retain_bytes`. Create the parent directory
first. The host retains complete job evidence before optional delivery. A failed
delivery is reported separately and does not change the job's recorded result.
An interrupted delivery is not retried automatically.

Scheduled results do not feed named policy-check evidence and do not chain jobs.
