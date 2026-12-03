//! Read-only joins and audience projection for a retained Factory report.
//! The caller obtains Work through its existing authorization owner. Evidence
//! files are selected by that reader; this module neither fetches nor grants it.
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn fields(value: &Value, names: &[&str]) -> Value {
    let mut result = json!({});
    for name in names {
        if let Some(value) = value.get(name) {
            result[*name] = value.clone();
        }
    }
    result
}

fn rows(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

fn time(value: &Value) -> Option<i64> {
    time::OffsetDateTime::parse(
        value.as_str()?,
        &time::format_description::well_known::Rfc3339,
    )
    .ok()
    .and_then(|at| i64::try_from(at.unix_timestamp_nanos() / 1_000_000).ok())
}

fn elapsed(start: Option<i64>, end: Option<i64>) -> Option<i64> {
    end.zip(start)
        .and_then(|(end, start)| (end >= start).then_some(end - start))
}

fn reference(room: &Value, work: &Value) -> String {
    let input = json!([room, work]).to_string();
    let hash: String = ring::digest::digest(&ring::digest::SHA256, input.as_bytes())
        .as_ref()
        .iter()
        .take(12)
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("work-{hash}")
}

fn key(page: &Value) -> (String, String) {
    (
        page["room_name"].as_str().unwrap_or("").into(),
        page["work_id"].as_str().unwrap_or("").into(),
    )
}

fn http_link(value: &Value) -> Value {
    match value.as_str() {
        Some(url)
            if (url.starts_with("https://") || url.starts_with("http://"))
                && !url.chars().any(char::is_control)
                && !url
                    .split_once("://")
                    .unwrap()
                    .1
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .contains('@') =>
        {
            json!(url)
        }
        _ => Value::Null,
    }
}

fn origin(record: &Value) -> Result<&str, String> {
    match record["origin"].as_str() {
        Some(value @ ("historical" | "synthetic" | "current" | "unavailable")) => Ok(value),
        _ => Err("Evidence origin must be historical, synthetic, current or unavailable".into()),
    }
}

/// Parse a retained GitHub job with its original attempt identity. Provider
/// wall time and runner phases have separate sources and nullable durations.
pub fn ci_attempt(record: &Value) -> Result<Value, String> {
    let job = &record["job"];
    for name in ["id", "run_id", "run_attempt"] {
        if job[name].as_u64().is_none_or(|n| n == 0) {
            return Err(format!("CI evidence requires job.{name}"));
        }
    }
    let mut result = fields(
        job,
        &[
            "id",
            "run_id",
            "run_attempt",
            "head_sha",
            "name",
            "status",
            "conclusion",
            "started_at",
            "completed_at",
            "labels",
        ],
    );
    result["origin"] = json!(origin(record)?);
    result["url"] = http_link(&job["html_url"]);
    result["workload"] = record["workload"].clone();
    result["profile"] = record["profile"].clone();
    result["cache"] = fields(&record["cache"], &["state", "source"]);
    result["provider_wall_ms"] = json!(elapsed(
        time(&job["started_at"]),
        time(&job["completed_at"])
    ));
    let mut steps = Vec::new();
    for step in rows(&job["steps"]) {
        let mut selected = fields(
            step,
            &[
                "name",
                "number",
                "status",
                "conclusion",
                "started_at",
                "completed_at",
            ],
        );
        selected["provider_wall_ms"] = json!(elapsed(
            time(&step["started_at"]),
            time(&step["completed_at"])
        ));
        selected["precision_ms"] = json!(1000);
        steps.push(selected);
    }
    result["steps"] = json!(steps);
    result["phases"] = json!(
        rows(&record["phases"])
            .map(|phase| {
                let mut phase = fields(
                    phase,
                    &[
                        "name",
                        "status",
                        "source",
                        "precision_ms",
                        "elapsed_ms",
                        "started_at",
                        "ended_at",
                    ],
                );
                if phase["elapsed_ms"]
                    .as_f64()
                    .is_some_and(|n| !n.is_finite() || n < 0.0)
                {
                    phase["elapsed_ms"] = Value::Null;
                }
                phase
            })
            .collect::<Vec<_>>()
    );
    result["coverage"] = json!({"provider_precision_ms":1000,"runner_phases":if result["phases"].as_array().is_some_and(|p| !p.is_empty()) {"recorded; see each source"} else {"unavailable"},"missing_history":"Not reconstructed. Observe missing fields on the next ordinary run."});
    Ok(result)
}

fn ci_key(value: &Value) -> String {
    format!(
        "{}:{}:{}",
        value["run_id"], value["run_attempt"], value["id"]
    )
}

fn selected_ci(value: &Value) -> String {
    format!(
        "{}:{}:{}",
        value["run_id"], value["attempt"], value["job_id"]
    )
}

fn integration(record: &Value, target: &Value) -> Result<Value, String> {
    let pr = &record["pull_request"];
    let head = pr["head"]["sha"].as_str().unwrap_or("");
    let matched = !head.is_empty()
        && target
            .as_str()
            .is_some_and(|r| r.ends_with(&format!("/commits/{head}")));
    Ok(
        json!({"origin":origin(record)?,"url":http_link(&pr["html_url"]),"head_sha":pr["head"]["sha"],
        "merge_commit_sha":if matched {pr["merge_commit_sha"].clone()} else {Value::Null},
        "merged_at":if matched {pr["merged_at"].clone()} else {Value::Null},
        "state":if !matched {"unmatched"} else if pr["merged"] == true && time(&pr["merged_at"]).is_some() && pr["merge_commit_sha"].is_string() {"integrated"} else if pr["state"] == "closed" {"closed_unmerged"} else {"awaiting_merge"}}),
    )
}

fn state(page: &Value, integration: &Value) -> &'static str {
    if page["ok"] == false {
        return "unavailable";
    }
    if page["source"]["freshness"] == "stale" {
        return "stale";
    }
    if page["current"]["state"] == "cancelled" {
        return "cancelled";
    }
    match page["current"]["acceptance_status"]["state"].as_str() {
        Some("accepted") if integration["state"] == "integrated" => "integrated",
        Some("accepted") if integration["state"] == "awaiting_merge" => "accepted_awaiting_merge",
        Some("accepted") => "accepted_integration_unknown",
        Some("rejected") => "rejected",
        _ if page["current"]["state"] == "done" => "execution_complete",
        _ if rows(&page["pending"]).next().is_some() => "actionable",
        _ => "unknown",
    }
}

fn project_timeline(
    page: &Value,
    shared: bool,
    allowed: &BTreeSet<(String, String)>,
    visible: &BTreeMap<(String, String), String>,
) -> Value {
    let mut result = fields(
        page,
        &[
            "schema_version",
            "ok",
            "status",
            "work_id",
            "room_name",
            "observed_at",
            "source",
            "coverage",
            "current",
            "pending",
            "events",
            "next_after",
            "pending_truncated",
            "related_work_truncated",
        ],
    );
    let local = reference(&page["room_name"], &page["work_id"]);
    result["local_ref"] = json!(local);
    // Whitelist nested producer fields. Unknown keys never become export data.
    result["current"] = fields(
        &page["current"],
        &[
            "title",
            "state",
            "version",
            "claim_generation",
            "target_generation",
            "acceptance_status",
            "target_ref",
            "publication",
            "external_ref",
        ],
    );
    result["current"]["external_ref"] = http_link(&result["current"]["external_ref"]);
    result["current"]["target_ref"] = http_link(&result["current"]["target_ref"]);
    result["current"]["publication"] = fields(
        &page["current"]["publication"],
        &[
            "work_version",
            "claim_generation",
            "execution_outcome",
            "published_at",
        ],
    );
    result["current"]["acceptance_status"] = fields(
        &page["current"]["acceptance_status"],
        &[
            "state",
            "reason",
            "target_generation",
            "requirements_version",
            "recorded_state",
        ],
    );
    result["source"] = fields(
        &page["source"],
        &["recorder", "clock", "precision_ms", "freshness"],
    );
    result["coverage"] = fields(
        &page["coverage"],
        &[
            "status",
            "first_participant_access",
            "observed_execution",
            "root_revisions",
            "participant_access_limit",
        ],
    );
    let rejected: BTreeSet<_> = rows(&page["events"])
        .filter(|e| !shared || e["work_id"] == page["work_id"])
        .filter(|e| e["boundaries"]["check_answer"]["verdict"] == "reject")
        .filter_map(|e| e["boundaries"]["subject"]["reference"]["target_generation"].as_i64())
        .collect();
    result["events"] = json!(
        rows(&page["events"])
            .filter_map(|event| {
                if shared && event["work_id"] != page["work_id"] {
                    return None;
                }
                let mut selected = fields(
                    event,
                    &[
                        "event_id",
                        "at",
                        "work_id",
                        "work_version",
                        "claim_generation",
                        "target_generation",
                        "source",
                        "operation",
                    ],
                );
                selected["boundaries"] = fields(
                    &event["boundaries"],
                    &["state", "claim_generation", "target_generation"],
                );
                if let Some(publication) = event["boundaries"].get("publication") {
                    selected["boundaries"]["publication"] = fields(
                        publication,
                        &[
                            "work_version",
                            "claim_generation",
                            "execution_outcome",
                            "published_at",
                        ],
                    );
                }
                selected["boundaries"]["check_answer"] = fields(
                    &event["boundaries"]["check_answer"],
                    &["verdict", "work_version", "answered_at"],
                );
                selected["boundaries"]["acceptance_decisions"] = json!(
                    rows(&event["boundaries"]["acceptance_decisions"])
                        .map(|d| fields(
                            d,
                            &[
                                "verdict",
                                "target_generation",
                                "requirements_version",
                                "work_version",
                                "decided_at"
                            ]
                        ))
                        .collect::<Vec<_>>()
                );
                if event["boundaries"]["publication"].is_object() {
                    selected["output_state"] = json!(if rejected
                        .contains(&event["target_generation"].as_i64().unwrap_or(-1))
                    {
                        "rejected"
                    } else if event["target_generation"].as_i64()
                        < page["current"]["target_generation"].as_i64()
                    {
                        "superseded"
                    } else {
                        "current"
                    });
                }
                for field in ["handoff", "ended_handoff"] {
                    if event[field].is_object() {
                        selected[field] = fields(
                            &event[field],
                            &[
                                "ready_at",
                                "ready_to_access_ms",
                                "ready_to_receipt_ms",
                                "action_received_at",
                                "open_age_ms",
                                "age_cutoff",
                            ],
                        );
                    }
                }
                if !shared {
                    selected["actor"] = fields(&event["actor"], &["kind", "id"]);
                }
                if shared {
                    selected["event_id"] = json!(format!("{local}-v{}", event["work_version"]));
                    selected["work_id"] = json!(local);
                }
                Some(selected)
            })
            .collect::<Vec<_>>()
    );
    result["pending"] = json!(
        rows(&page["pending"])
            // Root timelines also contain related check/challenge actions.
            // Their original Work must be selected before any fact is copied.
            .filter(|wait| {
                !shared
                    || allowed.contains(&(
                        page["room_name"].as_str().unwrap_or("").into(),
                        wait["action"]["work_id"].as_str().unwrap_or("").into(),
                    ))
            })
            .map(|wait| {
                let mut selected = fields(
                    wait,
                    &[
                        "ready_at",
                        "ready_at_source",
                        "action_received_at",
                        "open_age_ms",
                        "ready_to_receipt_ms",
                        "ready_to_access_ms",
                        "observed_execution",
                        "age_cutoff",
                    ],
                );
                selected["first_participant_access"] = fields(
                    &wait["first_participant_access"],
                    &["at", "source", "operation", "work_version"],
                );
                selected["action"] = fields(
                    &wait["action"],
                    &["kind", "work_id", "claim_generation", "target_generation"],
                );
                if !shared {
                    selected["action"]["participant"] =
                        fields(&wait["action"]["participant"], &["kind", "id"]);
                }
                let cause = &wait["cause"];
                let blocking = &cause["blocking_work"];
                let blocker_key = (
                    blocking["room_name"].as_str().unwrap_or("").into(),
                    blocking["work_id"].as_str().unwrap_or("").into(),
                );
                selected["cause"] = if cause["status"] == "observed" && cause["source"].is_string()
                {
                    let mut projected = fields(cause, &["status", "kind", "source", "at", "clock"]);
                    if let Some(local) = visible.get(&blocker_key) {
                        projected["blocker_ref"] = json!(local);
                    }
                    if !shared {
                        projected["blocking_work"] = fields(blocking, &["room_name", "work_id"]);
                        projected["blocking_invocation_id"] =
                            cause["blocking_invocation_id"].clone();
                    }
                    // A nondisclosed link does not reveal whether a private Work exists.
                    if shared && !visible.contains_key(&blocker_key) {
                        json!("unknown")
                    } else {
                        projected
                    }
                } else {
                    json!("unknown")
                };
                if shared {
                    selected["action"]["work_id"] =
                        json!(reference(&page["room_name"], &wait["action"]["work_id"]));
                }
                selected
            })
            .collect::<Vec<_>>()
    );
    if !shared {
        result["error"] = fields(&page["error"], &["message", "retry"]);
        result["metadata"] = fields(&page["metadata"], &["status", "reason"]);
    }
    if shared {
        result["work_id"] = json!(local);
        result["room_name"] = json!("disclosed");
        result["next_after"] = Value::Null;
        result.as_object_mut().unwrap().remove("pending_truncated");
        result
            .as_object_mut()
            .unwrap()
            .remove("related_work_truncated");
        // Related coverage and counters can otherwise reveal withheld checks.
        result["coverage"] = json!({"status":"audience_projection","history":"Only explicitly selected Work facts are disclosed."});
    }
    result
}

fn durations(page: &Value, integrated_at: Option<i64>, shared: bool) -> Value {
    let first = rows(&page["events"])
        .find(|e| e["work_id"] == page["work_id"] && e["work_version"] == 1)
        .and_then(|e| e["at"].as_i64());
    let mut identities = BTreeSet::new();
    let mut intervals: Vec<_> = rows(&page["invocations"])
        .filter(|i| i["origin"] == "protected_host_supervisor")
        .filter(|i| {
            identities.insert((
                i["origin"].to_string(),
                i["actor"]["id"].to_string(),
                i["invocation_id"].to_string(),
            ))
        })
        .filter_map(|i| i["spawned_at"].as_i64().zip(i["finished_at"].as_i64()))
        .filter(|(start, end)| end >= start)
        .collect();
    intervals.sort();
    let sum: i64 = intervals.iter().map(|(start, end)| end - start).sum();
    let mut union = 0;
    let mut until = i64::MIN;
    for (start, end) in &intervals {
        union += end - start.max(&until).min(end);
        until = until.max(*end);
    }
    let mut checks: BTreeMap<String, (Option<i64>, Option<i64>)> = BTreeMap::new();
    if !shared {
        for e in rows(&page["events"]).filter(|e| e["work_id"] != page["work_id"]) {
            let pair = checks.entry(e["work_id"].to_string()).or_default();
            if e["work_version"] == 1 {
                pair.0 = e["at"].as_i64();
            }
            if let Some(end) = e["boundaries"]["check_answer"]["answered_at"].as_i64() {
                pair.1 = Some(end);
            }
        }
    }
    let check_intervals: Option<Vec<_>> = checks
        .values()
        .map(|(start, end)| elapsed(*start, *end))
        .collect();
    json!({"assignment_to_integration_ms":elapsed(first,integrated_at),
        "accumulated_work_ms":if intervals.is_empty() {None} else {Some(sum)},
        "nested_checks_ms":check_intervals.filter(|v| !v.is_empty()).map(|v| v.into_iter().sum::<i64>()),
        "shared_overlap_ms":if intervals.is_empty() {None} else {Some(sum-union)},
        "limits":"Only retained boundaries. Accumulated work is protected-host process wall, counted once per invocation; it is not active labor. Nested check elapsed can overlap work. Concurrent intervals do not establish cause. Missing or audience-withheld boundaries remain unknown."})
}

/// Project the selected audience before computing counts, maxima, relationships
/// or serialization. `audience.work` is an explicit owning-reader disclosure.
pub fn build_report(
    report: &Value,
    evidence: &Value,
    audience: Option<&Value>,
    exported_at: i64,
) -> Result<Value, String> {
    if !evidence.is_null() && evidence["schema_version"] != 1 {
        return Err("Evidence requires schema_version 1".into());
    }
    if audience.is_some_and(|a| {
        a["schema_version"] != 1
            || !a["work"].is_array()
            || rows(&a["work"]).any(|w| {
                ["room_name", "work_id"]
                    .iter()
                    .any(|k| w[*k].as_str().is_none_or(str::is_empty))
            })
    }) {
        return Err("Audience requires schema_version 1 and a work selection".into());
    }
    let allowed: BTreeSet<_> = audience
        .into_iter()
        .flat_map(|a| rows(&a["work"]).map(key))
        .collect();
    let external: BTreeSet<_> = audience
        .into_iter()
        .flat_map(|a| rows(&a["external_refs"]))
        .filter_map(Value::as_str)
        .collect();
    let disclose = |reference: &Value| {
        audience.is_none() || reference.as_str().is_some_and(|r| external.contains(r))
    };
    let pages: Vec<_> = rows(&report["timelines"])
        .chain(rows(&report["blockers"]))
        .filter(|page| audience.is_none() || allowed.contains(&key(page)))
        .collect();
    let visible: BTreeMap<_, _> = pages
        .iter()
        .map(|page| (key(page), reference(&page["room_name"], &page["work_id"])))
        .collect();
    let shared = audience.is_some();
    let mut result = if shared {
        json!({"schema_version":1,"kind":"factory_report","ok":true,"audience":"selected_report","factory":{"name":"Disclosed Work"},"status":"audience_projection"})
    } else {
        fields(
            report,
            &[
                "schema_version",
                "kind",
                "ok",
                "audience",
                "factory",
                "room_name",
                "instance_dir",
                "status",
                "observed_at",
                "page",
            ],
        )
    };
    result["exported_at"] = json!(exported_at);
    if shared {
        result["observed_at"] = json!(pages.iter().filter_map(|p| p["observed_at"].as_i64()).min());
    }
    let mut timelines = Vec::new();
    let mut all_ci = Vec::new();
    let mut investigations = Vec::new();
    for page in pages {
        let mut projected = project_timeline(page, shared, &allowed, &visible);
        let selected = |record: &&Value| key(record) == key(page);
        let integrations: Vec<_> = rows(&evidence["integrations"])
            .filter(selected)
            .filter(|r| disclose(&r["pull_request"]["html_url"]))
            .map(|r| integration(r, &page["current"]["target_ref"]))
            .collect::<Result<_, _>>()?;
        if integrations.len() > 1 {
            return Err("Select one integration receipt per Work".into());
        }
        projected["integration"] = integrations
            .into_iter()
            .next()
            .unwrap_or_else(|| json!({"state":"unknown","origin":"unavailable"}));
        projected["monitor_state"] = json!(state(&projected, &projected["integration"]));
        projected["durations"] =
            durations(page, time(&projected["integration"]["merged_at"]), shared);
        let local = projected["local_ref"].clone();
        let mut ci = Vec::new();
        for record in rows(&evidence["ci"])
            .filter(selected)
            .filter(|r| disclose(&r["job"]["html_url"]))
        {
            let mut attempt = ci_attempt(record)?;
            attempt["work_ref"] = local.clone();
            attempt["target_ref"] = http_link(&record["target_ref"]);
            attempt["output_match"] = json!(attempt["head_sha"].as_str().is_some_and(|sha| {
                !sha.is_empty()
                    && record["target_ref"]
                        .as_str()
                        .is_some_and(|r| r.ends_with(&format!("/commits/{sha}")))
            }));
            attempt["local_ref"] = json!(format!(
                "ci-{}-{}-{}-{}",
                local.as_str().unwrap_or(""),
                attempt["run_id"],
                attempt["run_attempt"],
                attempt["id"]
            ));
            ci.push(attempt);
        }
        for record in rows(&evidence["investigations"])
            .filter(selected)
            .filter(|r| disclose(&r["reference"]))
        {
            let mut investigation = fields(
                record,
                &[
                    "hypothesis",
                    "owner",
                    "disposition",
                    "experiment_cost_ms",
                    "experiment_cost_scope",
                ],
            );
            investigation["origin"] = json!(origin(record)?);
            investigation["reference"] = http_link(&record["reference"]);
            investigation["repair_ref"] = http_link(&record["repair_ref"]);
            investigation["work_ref"] = local.clone();
            investigation["local_ref"] = json!(format!(
                "investigation-{}-{}",
                local.as_str().unwrap_or(""),
                reference(&record["reference"], &record["hypothesis"])
            ));
            investigation["allowance"] = json!({"kind":"advisory","limit_ms":record["allowance"]["limit_ms"],"enforcement":"No shared execution ceiling is claimed by this report."});
            let find = |name: &str| {
                ci.iter()
                    .find(|c| ci_key(c) == selected_ci(&record[name]))
                    .map(|c| c["local_ref"].clone())
            };
            investigation["baseline_ref"] = json!(find("baseline"));
            investigation["result_ref"] = json!(find("result"));
            let baseline = ci
                .iter()
                .find(|c| ci_key(c) == selected_ci(&record["baseline"]));
            let after = ci
                .iter()
                .find(|c| ci_key(c) == selected_ci(&record["result"]));
            let matched = baseline.zip(after).is_some_and(|(before, after)| {
                before["workload"].is_string()
                    && before["workload"] == after["workload"]
                    && before["profile"].is_string()
                    && before["profile"] == after["profile"]
                    && before["labels"].is_array()
                    && before["labels"] == after["labels"]
                    && after["output_match"] == true
                    && investigation["repair_ref"] == after["target_ref"]
            });
            investigation["comparison"] = json!(if matched {
                "matched workload, profile, platform and exact repair; inspect cache and phase coverage"
            } else {
                "unavailable: missing or mismatched attempt, workload, profile, platform or exact repair"
            });
            investigations.push(investigation);
        }
        projected["ci_refs"] = json!(ci.iter().map(|c| &c["local_ref"]).collect::<Vec<_>>());
        all_ci.extend(ci);
        projected["historical_handoffs"] = json!(
            rows(&evidence["handoffs"])
                .filter(selected)
                .filter(|r| disclose(&r["source"]))
                .map(|r| {
                    let mut handoff = fields(
                        r,
                        &[
                            "from",
                            "to",
                            "elapsed_ms",
                            "precision_ms",
                            "started_at",
                            "ended_at",
                            "source",
                        ],
                    );
                    handoff["origin"] = json!("historical");
                    handoff
                })
                .collect::<Vec<_>>()
        );
        timelines.push(projected);
    }
    let mut delays = Vec::new();
    let mut waits = Vec::new();
    for page in &timelines {
        for wait in rows(&page["pending"]) {
            let link = json!({"work_ref":page["local_ref"],"elapsed_ms":wait["open_age_ms"],"kind":wait["action"]["kind"]});
            if wait["open_age_ms"].as_i64().is_some() && page["source"]["freshness"] == "current" {
                waits.push(link);
            }
            if let Some(ms) = wait["ready_to_access_ms"].as_i64() {
                delays.push(json!({"work_ref":page["local_ref"],"elapsed_ms":ms}));
            }
        }
        for event in rows(&page["events"]) {
            if let Some(ms) = event["ended_handoff"]["ready_to_access_ms"].as_i64() {
                delays.push(json!({"work_ref":page["local_ref"],"elapsed_ms":ms}));
            }
        }
    }
    result["oldest_wait"] = json!(waits.into_iter().max_by_key(|w| w["elapsed_ms"].as_i64()));
    result["largest_delay"] = json!(delays.into_iter().max_by_key(|w| w["elapsed_ms"].as_i64()));
    result["largest_delay_ms"] = result["largest_delay"]["elapsed_ms"].clone();
    result["next_investigation"] = json!(
        investigations
            .iter()
            .find(|i| matches!(
                i["disposition"].as_str(),
                Some("open" | "needs_disposition" | "experiment_pending")
            ))
            .map(|i| &i["local_ref"])
    );
    result["timelines"] = json!(timelines);
    result["ci"] = json!(all_ci);
    result["investigations"] = json!(investigations);
    Ok(result)
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// All dynamic markup uses textContent. Escaping `<` also prevents an evidence
/// string from ending the inert application/json element before JSON parsing.
pub fn report_html(report: &Value) -> String {
    let data = report
        .to_string()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    let navigation: String = rows(&report["timelines"])
        .map(|page| {
            format!(
                "<a href=\"#{}\">{}</a> ",
                escape(page["local_ref"].as_str().unwrap_or("")),
                escape(page["current"]["title"].as_str().unwrap_or("Work"))
            )
        })
        .collect();
    format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>SafeYOLO Factory report</title><style>{}</style><body><header><p>SafeYOLO · read-only snapshot</p><h1>{} · Factory report</h1><p id=\"context\"></p></header><main><div id=\"highlights\"></div><nav id=\"controls\"><label>Filter Work <input id=\"filter\" type=\"search\" accesskey=\"/\"></label><label>State <select id=\"state\"><option value=\"\">All states</option></select></label><p>Tab follows links · / focuses the filter · Escape returns to the filtered view.</p></nav><nav aria-label=\"Selected Work\">{navigation}</nav><div id=\"list\"></div><article id=\"detail\" hidden tabindex=\"-1\"></article><noscript>Enable JavaScript to navigate this static report. The selected JSON is retained below.</noscript><details><summary>Selected evidence JSON</summary><pre id=\"evidence\"></pre></details></main><script id=\"report\" type=\"application/json\">{data}</script><script>{}</script></body></html>",
        include_str!("monitor.css"),
        escape(report["factory"]["name"].as_str().unwrap_or("Work")),
        include_str!("monitor.js")
    )
}

#[cfg(test)]
mod tests;
