//! Scoped reads of the canonical retained audit files, shared with host readers.
use crate::policy::{delegation::Agent, support::diagnostics::Scope};
use serde_json::{Value, json};

pub(crate) fn read(
    writer: &super::Writer,
    instance: &str,
    subjects: &[Agent],
    scope: &Scope,
) -> Value {
    let (path, settings) = writer.log_source();
    let pending = writer.wait_for_drain(std::time::Duration::from_millis(500));
    let mut rows = std::collections::VecDeque::new();
    let mut limitations = Vec::new();
    if !matches!(pending, Ok(true)) {
        limitations.push("audit queue freshness could not be established");
    }
    let files = match safeyolo_audit_log::retained(&path, &settings.backups) {
        Ok(files) => files,
        Err(_) => {
            return json!({"source":"audit","status":"unavailable","rows":[],"limitations":["retained audit sources could not be enumerated"]});
        }
    };
    if files.is_empty() {
        return json!({"source":"audit","status":"unavailable","rows":[],"limitations":["the configured retained audit source is absent; no replacement window was collected"]});
    }
    let mut ambiguous = 0;
    let mut omitted = 0;
    let mut retained_bytes = 0;
    let mut readable_files = 0;
    // Each file uses the same validated, bounded tail as the operator reader.
    for path in files.into_iter().rev() {
        let tail = match super::local_tail(&path, None, 10_000) {
            Ok(tail) => tail,
            Err(_) => {
                limitations.push("a selected audit source was lost, unreadable or invalid");
                continue;
            }
        };
        readable_files += 1;
        if tail.lines_read > tail.rows.len() {
            limitations.push("audit search was limited to the retained tail");
        }
        for (_, row) in tail.rows {
            if !scope.contains_time(row["ts"].as_str().unwrap_or("")) {
                continue;
            }
            let run = &row["details"]["sandbox_run"];
            let subject = subjects.iter().find(|subject| {
                row["agent"] == subject.name
                    && run["agent"] == subject.name
                    && run["agent_id"] == subject.agent_id
                    && row["details"]["instance_id"] == instance
                    && scope.runs.get(&subject.agent_id).is_none_or(|runs| {
                        runs.is_empty()
                            || run["run_id"]
                                .as_str()
                                .is_some_and(|id| runs.iter().any(|run| run == id))
                    })
            });
            let selected = if scope.audit
                && let Some(subject) = subject
            {
                Some(json!({"source":"audit","subject_id":subject.agent_id,"record":row}))
            } else if row.get("agent").is_some() {
                if subjects.iter().any(|a| row["agent"] == a.name) && run["agent_id"].is_null() {
                    ambiguous += 1;
                }
                None
            } else if row["event"] == "ops.resource_condition"
                && row["details"]["instance_id"] != instance
            {
                None
            } else {
                safeyolo_audit_log::system_record(&row, &scope.system_categories)
            };
            if let Some(selected) = selected {
                let bytes = selected.to_string().len();
                retained_bytes += bytes;
                rows.push_back((bytes, selected));
                while rows.len() > 2000 || retained_bytes > 3 * 1024 * 1024 {
                    retained_bytes -= rows.pop_front().expect("retained row").0;
                    omitted += 1;
                }
            }
        }
    }
    if ambiguous > 0 {
        limitations.push(
            "name-only historical records were excluded; durable ownership cannot be established",
        );
    }
    if omitted > 0 {
        limitations.push("authorized results exceeded the collection row or byte limit");
    }
    let rows: Vec<_> = rows.into_iter().map(|(_, row)| row).collect();
    limitations.sort();
    limitations.dedup();
    json!({"source":"audit","status":if readable_files == 0 {"unavailable"} else if limitations.is_empty(){"complete_retained_search"}else{"incomplete_search"},
        "rows":rows,"limitations":limitations,"ambiguous_name_only_records":ambiguous,"omitted":omitted,
        "retention":"Only currently retained configured audit files were searched. Absence cannot establish that an event never occurred."})
}
