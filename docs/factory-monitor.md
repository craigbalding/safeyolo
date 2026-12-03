# Follow Work waits and CI evidence

On the owning host, select the same SafeYOLO instance that owns the Factory.
The Factory must have an approved snapshot and readable Coord state. These
commands read retained facts and write only the redirected local files:

```sh
safeyolo factory report backlog
safeyolo factory report backlog --json > factory-report.json
safeyolo factory report backlog --evidence retained-evidence.json --html > factory-report.html
```

Open `factory-report.html` in a browser. The first three cards identify the
oldest actionable wait, largest evidenced handoff delay and investigation
needing disposition. Filter by title or state, then open a Work row. Follow
**Trace the blocker** when a protected scheduling decision identifies readable
blocking Work. Open its build/test evidence or the linked investigation. Use
**Back to filtered Work** to return. Tab follows links, `/` focuses the filter
and Escape returns to the list. Detail fragments remain stable when reopening
the same snapshot. Phase bars have numeric text equivalents.

The snapshot records its export time and evidence cutoffs. Reopening it does
not refresh source authority or evidence. Live Work reads, pagination and
blocker drill-down still use current room authorization. A static recipient
receives only the selected bytes; receiving a report grants no source access.
The report contains its scripts and styles and does not fetch source evidence.

## Retained evidence input

The optional evidence file is an owning-reader selection, not another Work
store. It uses `schema_version: 1` and optional `ci`, `integrations`,
`investigations` and `handoffs` arrays. Every entry identifies the same
`room_name` and `work_id` as a selected Work timeline. Unmatched entries do not
enter the report. Keep private raw records in their existing evidence location.

For `ci`, retain the original GitHub job response as `job`. Its `id`, `run_id`
and `run_attempt` select one attempt. Preserve `head_sha`, `labels`, timestamps,
conclusion, steps and `html_url`. Supply the immutable output URL as
`target_ref`, and record `origin` as `historical`, `current`, `synthetic` or
`unavailable`. Supply the observed `profile`, `workload` and
`cache: {"state": "...", "source": "..."}`. Missing values stay unknown.
Optional `phases` entries record `name`, `status`, `source`, `elapsed_ms` and
`precision_ms`. Use null when the runner did not record a phase. A step that
mixes compilation and tests remains mixed. Skipped and reused work does not
become a measured zero-duration execution.

For `integrations`, retain the provider pull-request response as `pull_request`
and its `origin`. The current output must match `head.sha` before `merged`,
`merged_at` and `merge_commit_sha` can establish integration. Acceptance alone
does not establish a merge. Missing or unmatched integration remains unknown.

An `investigations` entry supplies the existing public `reference`,
`hypothesis`, `owner`, `disposition`, `experiment_cost_ms`, its
`experiment_cost_scope` and immutable
`repair_ref`. Its `baseline` and `result` each select
`{"run_id": 123, "attempt": 1, "job_id": 456}`. A matched comparison requires
the same workload, profile and platform, and the result's exact repair source.
Cache and phase differences remain visible. `allowance.limit_ms` is advisory;
this reader neither dispatches CI nor enforces a shared execution ceiling.

Historical `handoffs` preserve `from`, `to`, `elapsed_ms`, `precision_ms`,
`started_at`, `ended_at` and `source`. Preserve the original endpoint meanings
and precision. If absolute timestamps were not disclosed, keep them null.
Do not substitute a later handoff or rerun an old job to fill timing gaps.
Observe missing fields on the next ordinary run.

The public [retained CI fixture](../tests/fixtures/work-monitor-evidence.json)
shows the input shape. Its CI jobs and four handoff intervals are historical.
Its Work association is a synthetic rendering fixture, not a live factory
claim. The Ubuntu diagnostics provider step was 332 seconds and then 1 second.
The baseline runner recorded 325 seconds of Cargo and 0.06 seconds executing
three tests. Those durations have different endpoints and precision.

## Select a report audience

The default audience is the owning operator. Before disclosing a report,
create an audience file that explicitly selects the Work to disclose:

```json
{
  "schema_version": 1,
  "work": [{"room_name": "backlog", "work_id": "EXACT_SELECTED_WORK_ID"}],
  "external_refs": []
}
```

Under the owning host account, pass that selection before sharing the file:

```sh
safeyolo factory report backlog --evidence retained-evidence.json --audience audience.json --html > selected-report.html
```

The projection runs before headline metrics and JSON or HTML serialization.
It omits unselected Work, private-derived relationships, counters and cursors.
It replaces internal Work/event references with opaque local links. A withheld
blocker looks unknown, whether or not a private blocker exists. Selected Work
titles remain disclosed. To include an attachment, add its exact source URL to
`external_refs`: the job `html_url`, investigation `reference`, pull-request
`html_url` or historical handoff `source`. An empty list discloses no attachments.
Selecting Work alone does not disclose linked private evidence or its counts. Inspect
the delivered bytes as well as the visible page before publishing.

Elapsed assignment-to-integration time, nested check elapsed, accumulated
protected-host process wall and concurrent process overlap remain separate.
A shared invocation is counted once by origin, actor and invocation identity.
None of these metrics establishes active labor or a scheduling cause. Missing
boundaries remain unknown. Cancelled, rejected, historical or superseded
outputs, stale reads and unavailable sources retain their distinct meanings.
