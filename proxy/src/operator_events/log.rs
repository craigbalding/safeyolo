//! One bounded host follower of the writer's effective destination/retention.
use bytes::Bytes;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroize;

const BATCH: usize = 1024 * 1024;
// Preserve the replaced operator feed's 8 MiB message bound.
const RECORD: usize = 8 * 1024 * 1024;
// Bound filesystem lookups when retention is configured larger than a live
// reader can traverse in one turn. A skipped range is an explicit history gap.
const ROTATIONS: usize = 64;

pub(super) struct Readout {
    pub records: Vec<Bytes>,
    pub readable: bool,
    pub gap: Option<&'static str>,
    pub refresh_pending: bool,
}
pub(super) struct Follower {
    path: PathBuf,
    backups: usize,
    file: Option<File>,
    offset: u64,
    anchor: Vec<u8>,
    pending: Vec<u8>,
    skipping: bool,
}
fn identity(file: &File) -> std::io::Result<(u64, u64)> {
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino()))
}
fn backup(path: &Path, index: usize) -> PathBuf {
    if index == 0 {
        return path.to_owned();
    }
    crate::audit::backup(path, &index.into())
}

fn non_null_opt_str<'de, D>(deserializer: D) -> Result<Option<std::borrow::Cow<'de, str>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s: std::borrow::Cow<'de, str> = serde::Deserialize::deserialize(deserializer)?;
    Ok(Some(s))
}

fn non_null_opt_raw<'de, D>(
    deserializer: D,
) -> Result<Option<&'de serde_json::value::RawValue>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw: &'de serde_json::value::RawValue = serde::Deserialize::deserialize(deserializer)?;
    Ok(Some(raw))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct QuickSandboxRun<'a> {
    #[serde(borrow)]
    agent: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    agent_id: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    run_id: std::borrow::Cow<'a, str>,
}

#[allow(dead_code)]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct QuickFlowDetails<'a> {
    #[serde(borrow)]
    instance_id: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    runtime_id: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    client_connection_id: std::borrow::Cow<'a, str>,
    #[serde(default, borrow)]
    server_connection_id: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow)]
    connect_request_id: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow)]
    route: Option<std::borrow::Cow<'a, str>>,
    #[serde(default)]
    upstream_status: Option<u16>,
    #[serde(default)]
    prepared_status: Option<u16>,
    #[serde(default, borrow)]
    first_failure: Option<&'a serde_json::value::RawValue>,
    #[serde(default, borrow)]
    response_progress: Option<crate::audit::ResponseProgress<&'a str>>,
    #[serde(default, borrow)]
    method: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow)]
    path: Option<std::borrow::Cow<'a, str>>,
    #[serde(default)]
    ms: Option<f64>,
    #[serde(default)]
    response_bytes: Option<u64>,
    #[serde(default, borrow, deserialize_with = "non_null_opt_raw")]
    attribution: Option<&'a serde_json::value::RawValue>,
    #[serde(default, borrow)]
    sandbox_run: Option<QuickSandboxRun<'a>>,
}

#[allow(dead_code)]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct QuickEnvelope<'a> {
    schema_version: i64,
    #[serde(default, borrow, deserialize_with = "non_null_opt_str")]
    event_id: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow)]
    ts: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    event: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    kind: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    severity: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    summary: std::borrow::Cow<'a, str>,
    #[serde(default, borrow, deserialize_with = "non_null_opt_str")]
    request_id: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "non_null_opt_str")]
    agent: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "non_null_opt_str")]
    addon: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "non_null_opt_str")]
    control: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "non_null_opt_str")]
    decision: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "non_null_opt_str")]
    host: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow)]
    details: &'a serde_json::value::RawValue,
}

fn non_empty_trimmed(s: &str) -> bool {
    !s.trim().is_empty()
}

/// Fast-path filter for high-volume non-operator `traffic.flow` lines.
/// Enforces the full `parse_record` envelope and NSM `Flow` schema using
/// borrowed zero-allocation deserialization when ASCII; any approval-bearing,
/// failure-bearing, other event type, or malformed line falls through to
/// `parse_record` so `output.gap` and operator delivery remain exact.
fn is_skippable_non_operator_line(line: &str) -> bool {
    let Ok(env) = serde_json::from_str::<QuickEnvelope<'_>>(line) else {
        return false;
    };
    if env.schema_version != crate::audit::SCHEMA_VERSION
        || env.event.as_ref() != "traffic.flow"
        || env.kind.as_ref() != "traffic"
        || !matches!(
            env.severity.as_ref(),
            "critical" | "high" | "medium" | "low"
        )
        || env.summary.is_empty()
        || time::OffsetDateTime::parse(
            env.ts.as_ref(),
            &time::format_description::well_known::Rfc3339,
        )
        .is_err()
    {
        return false;
    }
    if env
        .event_id
        .as_deref()
        .is_some_and(|id| !(1..=128).contains(&id.chars().count()))
    {
        return false;
    }
    if env.decision.as_deref().is_some_and(|decision| {
        !matches!(
            decision,
            "allow" | "deny" | "warn" | "require_approval" | "budget_exceeded" | "log"
        )
    }) {
        return false;
    }
    // Flow records require request identity. The envelope's event_id remains
    // optional, including on the native connection-events producer.
    if !env.request_id.as_deref().is_some_and(non_empty_trimmed) {
        return false;
    }
    let Ok(details) = serde_json::from_str::<QuickFlowDetails<'_>>(env.details.get()) else {
        return false;
    };
    if details.first_failure.is_some() {
        return false;
    }
    if !non_empty_trimmed(&details.instance_id)
        || !non_empty_trimmed(&details.runtime_id)
        || !non_empty_trimmed(&details.client_connection_id)
    {
        return false;
    }
    if details
        .server_connection_id
        .as_deref()
        .is_some_and(|s| !non_empty_trimmed(s))
        || details
            .connect_request_id
            .as_deref()
            .is_some_and(|s| !non_empty_trimmed(s))
    {
        return false;
    }
    if details
        .route
        .as_deref()
        .is_some_and(|r| !matches!(r, "direct" | "parent" | "provider"))
    {
        return false;
    }
    if details
        .upstream_status
        .is_some_and(|s| !(100..=999).contains(&s))
        || details
            .prepared_status
            .is_some_and(|s| !(100..=999).contains(&s))
    {
        return false;
    }
    if let Some(raw) = details.attribution {
        let s = raw.get();
        if !s.trim_start().starts_with('{')
            || s.contains("\\u")
            || s.bytes()
                .filter(|&b| matches!(b, b'{' | b'['))
                .take(65)
                .count()
                > 64
        {
            return false;
        }
    }
    if let Some(run) = &details.sandbox_run
        && (!non_empty_trimmed(&run.agent)
            || !non_empty_trimmed(&run.agent_id)
            || env.agent.as_deref() != Some(run.agent.as_ref())
            || run.run_id.len() != 32
            || !run.run_id.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    if details.response_progress.as_ref().is_some_and(|progress| {
        !progress.valid_for_flow(
            &details.instance_id,
            &details.runtime_id,
            &details.client_connection_id,
            details.upstream_status,
            details.prepared_status,
        )
    }) {
        return false;
    }
    true
}
impl Follower {
    pub fn new(path: PathBuf, settings: crate::audit::Settings) -> Self {
        let mut follower = Self {
            path,
            backups: settings
                .backups
                .to_string()
                .parse::<usize>()
                .unwrap_or(ROTATIONS)
                .min(ROTATIONS),
            file: None,
            offset: 0,
            anchor: Vec::new(),
            pending: Vec::new(),
            skipping: false,
        };
        // Fix the starting position before any client can receive its 101.
        // A missing file starts at zero when the writer creates it.
        let _ = follower.open(true);
        follower
    }
    fn open(&mut self, tail: bool) -> std::io::Result<()> {
        let mut file = File::open(&self.path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::other("audit source is not a file"));
        }
        self.offset = if tail { file.metadata()?.len() } else { 0 };
        if tail && self.offset > 0 {
            file.seek(SeekFrom::Start(self.offset - 1))?;
            let mut last = [0];
            file.read_exact(&mut last)?;
            self.skipping = last[0] != b'\n';
        }
        self.anchor.resize(self.offset.min(64) as usize, 0);
        let anchor_start = self.offset - self.anchor.len() as u64;
        file.read_exact_at(&mut self.anchor, anchor_start)?;
        file.seek(SeekFrom::Start(self.offset))?;
        self.file = Some(file);
        Ok(())
    }
    pub fn read(&mut self) -> Readout {
        let mut output = Readout {
            records: Vec::new(),
            readable: true,
            gap: None,
            refresh_pending: false,
        };
        if self.file.is_none() && self.open(false).is_err() {
            // No archive is still unavailable, even if pending state is readable.
            output.readable = false;
            return output;
        }
        let result = self.read_inner(&mut output);
        if result.is_err() {
            output.readable = false;
        }
        output
    }
    fn read_inner(&mut self, output: &mut Readout) -> std::io::Result<()> {
        let mut remaining = BATCH;
        let mut transitions = 0;
        loop {
            let file = self.file.as_mut().expect("opened source");
            let mut anchor = vec![0u8; self.anchor.len()];
            let replaced = file
                .read_exact_at(&mut anchor, self.offset - self.anchor.len() as u64)
                .is_err()
                || anchor != self.anchor;
            if file.metadata()?.len() < self.offset || replaced {
                output.gap = Some("audit log truncated; historical records may be missing");
                self.pending.zeroize();
                self.pending.clear();
                self.skipping = false;
                self.offset = 0;
                self.anchor.clear();
                file.seek(SeekFrom::Start(0))?;
            }
            let mut chunk = [0u8; 16 * 1024];
            let count = file.read(&mut chunk[..remaining.min(16 * 1024)])?;
            self.offset += count as u64;
            remaining -= count;
            for byte in &chunk[..count] {
                if self.skipping {
                    if *byte == b'\n' {
                        self.skipping = false;
                    }
                    continue;
                }
                if *byte == b'\n' {
                    if self.pending.last() == Some(&b'\r') {
                        self.pending.pop();
                    }
                    match std::str::from_utf8(&self.pending) {
                        Ok(line) if is_skippable_non_operator_line(line) => {}
                        Ok(line) => match crate::audit::parse_record(line) {
                            Ok(mut event) => {
                                if super::is_operator_event(&event) {
                                    output.refresh_pending |= super::refreshes_pending(&event);
                                    output.records.push(Bytes::copy_from_slice(&self.pending));
                                }
                                crate::credentials::wipe_json(&mut event);
                            }
                            Err(_) => {
                                output.gap = Some(
                                    "invalid audit record skipped; historical records may be missing",
                                )
                            }
                        },
                        Err(_) => {
                            output.gap = Some(
                                "invalid audit record skipped; historical records may be missing",
                            )
                        }
                    }
                    self.pending.zeroize();
                    self.pending.clear();
                } else if self.pending.len() == RECORD {
                    self.pending.zeroize();
                    self.pending.clear();
                    self.skipping = true;
                    output.gap =
                        Some("oversized audit record skipped; historical records may be missing");
                } else {
                    self.pending.push(*byte);
                }
            }
            self.anchor.extend_from_slice(&chunk[..count]);
            if self.anchor.len() > 64 {
                self.anchor.drain(..self.anchor.len() - 64);
            }
            chunk.zeroize();
            if remaining == 0 {
                return Ok(());
            }
            if count > 0 {
                continue;
            }
            let current = File::open(&self.path)?;
            if !current.metadata()?.is_file() {
                return Err(std::io::Error::other("audit source is not a file"));
            }
            let old = identity(self.file.as_ref().expect("opened source"))?;
            if identity(&current)? == old {
                return Ok(());
            }
            // The old handle stays open across rename. Walk retained successors
            // in file order, including multiple rotations between host reads.
            let mut found = None;
            for index in 1..=self.backups {
                match File::open(backup(&self.path, index)) {
                    Ok(file) if identity(&file)? == old => {
                        found = Some(index);
                        break;
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
            let next = match found {
                Some(index) if index > 1 => File::open(backup(&self.path, index - 1))?,
                Some(_) => current,
                None => {
                    output.gap = Some("audit retention gap; historical records may be missing");
                    current
                }
            };
            if !self.pending.is_empty() || self.skipping {
                output.gap = Some(
                    "partial audit record lost at rotation; historical records may be missing",
                );
            }
            self.pending.zeroize();
            self.pending.clear();
            self.skipping = false;
            self.offset = 0;
            self.anchor.clear();
            self.file = Some(next);
            transitions += 1;
            if transitions > ROTATIONS {
                return Ok(());
            }
        }
    }
}
impl Drop for Follower {
    fn drop(&mut self) {
        self.pending.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    fn event(summary: &str) -> String {
        let root = tempfile::tempdir().unwrap();
        let writer =
            crate::audit::Writer::new(root.path().join("log"), crate::audit::Settings::default());
        writer
            .emit(crate::audit::Event::new(
                "agent.stopped",
                crate::audit::Kind::Agent,
                crate::audit::Severity::Low,
                summary,
            ))
            .unwrap();
        writer.shutdown(std::time::Duration::from_secs(2)).unwrap();
        fs::read_to_string(root.path().join("log")).unwrap()
    }
    #[test]
    fn partial_rotation_retention_and_read_failure_are_explicit() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("audit");
        fs::write(&path, event("before attachment")).unwrap();
        let mut follower = Follower::new(path.clone(), crate::audit::Settings::default());
        assert!(follower.read().records.is_empty());
        let line = event("partial then completed");
        let split = line.len() / 2;
        File::options()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&line.as_bytes()[..split])
            .unwrap();
        assert!(follower.read().records.is_empty());
        File::options()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&line.as_bytes()[split..])
            .unwrap();
        assert_eq!(follower.read().records.len(), 1);
        fs::rename(&path, backup(&path, 2)).unwrap();
        fs::write(backup(&path, 1), event("intermediate")).unwrap();
        fs::write(&path, event("current")).unwrap();
        let read = follower.read();
        assert_eq!(read.records.len(), 2);
        assert!(read.gap.is_none());
        fs::remove_file(&path).unwrap();
        assert!(!follower.read().readable);
        fs::write(&path, event("after gap")).unwrap();
        let read = follower.read();
        assert_eq!(read.records.len(), 1);
        assert!(!read.refresh_pending);
        assert!(read.gap.is_some());
    }

    #[test]
    fn recorded_approval_decisions_require_pending_reconciliation() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("audit");
        fs::write(&path, []).unwrap();
        let mut follower = Follower::new(path.clone(), crate::audit::Settings::default());
        let writer = crate::audit::Writer::new(path, crate::audit::Settings::default());
        writer
            .emit(crate::audit::Event::new(
                "admin.approval_decided",
                crate::audit::Kind::Admin,
                crate::audit::Severity::High,
                "Canonical approval resolved",
            ))
            .unwrap();
        writer.shutdown(std::time::Duration::from_secs(2)).unwrap();
        let read = follower.read();
        assert_eq!(read.records.len(), 1);
        assert!(read.refresh_pending);
        assert!(read.gap.is_none());
    }

    #[tokio::test]
    async fn retained_actual_writer_rotations_follow_every_filename() {
        for name in ["audit.log", "audit.jsonl", "audit", "audit."] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join(name);
            let settings = crate::audit::Settings {
                max_bytes: 1.into(),
                backups: 3.into(),
                ..Default::default()
            };
            let writer = crate::audit::Writer::new(path.clone(), settings.clone());
            let record = |summary: &str| {
                crate::audit::Event::new(
                    "admin.approval_decided",
                    crate::audit::Kind::Admin,
                    crate::audit::Severity::High,
                    summary,
                )
            };
            writer
                .emit_confirmed(record("before attachment"))
                .await
                .unwrap();
            let mut follower = Follower::new(path, settings);
            // Each receipt finishes a distinct writer batch and actual rename.
            for summary in ["first", "second", "third"] {
                writer.emit_confirmed(record(summary)).await.unwrap();
            }
            let read = follower.read();
            let summaries: Vec<_> = read
                .records
                .iter()
                .map(|line| {
                    serde_json::from_slice::<serde_json::Value>(line).unwrap()["summary"].clone()
                })
                .collect();
            assert_eq!(
                summaries,
                ["first", "second", "third"],
                "destination {name}; gap={:?}",
                read.gap
            );
            assert!(read.readable);
            assert!(
                read.gap.is_none(),
                "retained writer records are not a gap: {name}"
            );
            assert!(read.refresh_pending);
            writer.shutdown(std::time::Duration::from_secs(2)).unwrap();
        }
    }
    #[test]
    fn first_file_and_rewritten_partial_tail_are_detected() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("audit");
        let mut follower = Follower::new(path.clone(), crate::audit::Settings::default());
        assert!(!follower.read().readable);
        fs::write(&path, event("first file after startup")).unwrap();
        assert_eq!(follower.read().records.len(), 1);
        File::options()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"partial failed append")
            .unwrap();
        assert!(follower.read().records.is_empty());
        // A writer can truncate a failed append and replace it with more bytes
        // before the reader checks length again, without changing the inode.
        fs::write(&path, event(&"rewritten".repeat(100))).unwrap();
        let read = follower.read();
        assert_eq!(read.records.len(), 1);
        assert!(read.gap.is_some());
    }

    #[test]
    fn oversized_partial_is_bounded_and_never_parsed_as_a_suffix() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("audit");
        fs::write(&path, []).unwrap();
        let mut follower = Follower::new(path.clone(), crate::audit::Settings::default());
        let mut file = File::options().append(true).open(path).unwrap();
        file.write_all(&vec![b'x'; RECORD + 1]).unwrap();
        file.write_all(event("suffix is not a record").as_bytes())
            .unwrap();
        file.write_all(event("next complete record").as_bytes())
            .unwrap();
        for _ in 0..RECORD / BATCH {
            assert!(follower.read().records.is_empty());
        }
        let read = follower.read();
        assert_eq!(read.records.len(), 1);
        assert!(read.gap.is_some());
        assert!(follower.pending.len() <= RECORD);
    }

    #[tokio::test]
    async fn quick_filter_accepts_native_flows_and_checks_terminal_progress() {
        use crate::{ConnectionIdentity, Runtime, connection_events::Flow};
        use serde_json::json;

        let root = tempfile::tempdir().unwrap();
        let policy = root.path().join("policy.json");
        std::fs::write(&policy, "{}").unwrap();
        let config = serde_json::from_value(json!({
            "listeners":[{"agent_id":"alice","source_id":"192.0.2.20","socket_path":root.path().join("alice.sock")}],
            "policy_file":policy,"data_dir":root.path().join("data"),"readiness_file":root.path().join("ready"),
            "audit_log_path":root.path().join("audit.jsonl"),"flow_store_enabled":false,
            "flow_store_db_path":root.path().join("unused.sqlite3"),
            "circuit_breaker_enabled":false,"circuit_state_file":""
        }))
        .unwrap();
        let runtime = Runtime::new(config, "test", None, None).unwrap();
        let identity = ConnectionIdentity {
            agent_id: "alice".into(),
            authorization_principal: None,
            policy_checks: Vec::new(),
            run: None,
            connection_id: "C1".into(),
            source_id: None,
            ingress_binding: None,
        };
        let mut flow = Flow::new(&runtime, &identity, "R1").unwrap();
        flow.method = Some("GET".into());
        flow.path = Some("/".into());
        flow.upstream_status = Some(200);
        flow.prepared_status = Some(200);
        let scope = runtime
            .connection_events
            .as_ref()
            .unwrap()
            .request_scope(&identity);
        flow.response_progress = Some(json!({
            "instance_id":scope.instance_id, "runtime_id":scope.runtime_id,
            "client_connection_id":"C1", "phase":"terminal", "upstream_status":200,
            "prepared_status":200, "headers_unix_ms":1, "first_data_ms":null,
            "last_data_ms":null, "elapsed_ms":2, "last_progress_age_ms":2,
            "upstream_body_bytes":0, "downstream_body_bytes":0,
            "upstream_protocol":"complete", "downstream_body":"complete",
            "client_receipt":"unknown"
        }));
        drop(flow);
        assert!(
            runtime
                .audit
                .shutdown(std::time::Duration::from_secs(2))
                .unwrap()
        );
        let lines = fs::read_to_string(root.path().join("audit.jsonl")).unwrap();
        let line = lines
            .lines()
            .find(|line| line.contains("traffic.flow"))
            .unwrap();
        let valid = crate::audit::parse_record(line).unwrap();
        assert!(valid.get("event_id").is_none());
        assert!(valid["details"]["first_failure"].is_null());
        assert!(
            is_skippable_non_operator_line(line),
            "native flow must use the borrowed filter"
        );

        for (field, value) in [
            ("instance_id", json!("another instance")),
            ("runtime_id", json!("another runtime")),
            ("client_connection_id", json!("another connection")),
            ("phase", json!("waiting_for_upstream_data")),
            ("upstream_status", json!(201)),
            ("prepared_status", json!(201)),
            ("elapsed_ms", json!(-1)),
            ("last_progress_age_ms", json!(3)),
            ("upstream_body_bytes", json!(1)),
            ("upstream_protocol", json!("invented")),
            ("downstream_body", json!("invented")),
            ("client_receipt", json!("confirmed")),
            ("unknown_field", json!(true)),
        ] {
            let mut row = valid.clone();
            row["details"]["response_progress"][field] = value;
            let line = row.to_string();
            assert!(!is_skippable_non_operator_line(&line), "{field}");
            assert!(crate::audit::parse_record(&line).is_err(), "{field}");
        }
        let mut failed = valid;
        failed["details"]["first_failure"] = json!({
            "component":"proxy", "stage":"http_send_or_headers",
            "category":"http_error", "hop_status":null, "elapsed_ms":2
        });
        let failed = failed.to_string();
        assert!(crate::audit::parse_record(&failed).is_ok());
        assert!(!is_skippable_non_operator_line(&failed));
    }

    #[test]
    fn quick_envelope_never_swallows_corrupt_traffic_flow_and_skips_valid_flow() {
        let valid_flow = r#"{"schema_version":2,"event_id":"ev-1","ts":"2026-01-01T00:00:00Z","event":"traffic.flow","kind":"traffic","severity":"low","summary":"GET example.com/ 200","request_id":"req-1","agent":"alice","details":{"instance_id":"inst-1","runtime_id":"run-1","client_connection_id":"conn-1","upstream_status":200,"method":"GET","path":"/","ms":1.2,"attribution":{"evidence_owner":"alice"}}}"#;
        assert!(is_skippable_non_operator_line(valid_flow));

        let corrupt_lines = [
            // Invalid timestamp, severity, and missing details
            r#"{"schema_version":2,"ts":"not-a-date","event":"traffic.flow","kind":"traffic","severity":"bogus","summary":"x"}"#,
            // Unknown top-level field + null approval
            r#"{"schema_version":2,"event_id":"ev-1","ts":"2026-01-01T00:00:00Z","event":"traffic.flow","kind":"traffic","severity":"low","summary":"x","request_id":"req-1","approval":null,"rogue":1,"details":{"instance_id":"i","runtime_id":"r","client_connection_id":"c"}}"#,
            // Invalid sandbox_run hex length
            r#"{"schema_version":2,"event_id":"ev-1","ts":"2026-01-01T00:00:00Z","event":"traffic.flow","kind":"traffic","severity":"low","summary":"x","request_id":"req-1","agent":"alice","details":{"instance_id":"i","runtime_id":"r","client_connection_id":"c","sandbox_run":{"agent":"alice","agent_id":"ag-1","run_id":"short"}}}"#,
            // Explicit null optional string field
            r#"{"schema_version":2,"event_id":"ev-1","ts":"2026-01-01T00:00:00Z","event":"traffic.flow","kind":"traffic","severity":"low","summary":"x","request_id":"req-1","host":null,"details":{"instance_id":"i","runtime_id":"r","client_connection_id":"c"}}"#,
            // Explicit null attribution (rejected by nsm::validate)
            r#"{"schema_version":2,"event_id":"ev-1","ts":"2026-01-01T00:00:00Z","event":"traffic.flow","kind":"traffic","severity":"low","summary":"x","request_id":"req-1","details":{"instance_id":"i","runtime_id":"r","client_connection_id":"c","attribution":null}}"#,
            // Unpaired UTF-16 surrogate inside details.attribution (rejected by serde_json::Value)
            r#"{"schema_version":2,"event_id":"ev-1","ts":"2026-01-01T00:00:00Z","event":"traffic.flow","kind":"traffic","severity":"low","summary":"x","request_id":"req-1","details":{"instance_id":"i","runtime_id":"r","client_connection_id":"c","attribution":{"k":"\uD800"}}}"#,
        ];
        let deep_attr = format!(
            r#"{{"schema_version":2,"event_id":"ev-1","ts":"2026-01-01T00:00:00Z","event":"traffic.flow","kind":"traffic","severity":"low","summary":"x","request_id":"req-1","details":{{"instance_id":"i","runtime_id":"r","client_connection_id":"c","attribution":{{"a":{}{}}}}}}}"#,
            "[".repeat(130),
            "]".repeat(130)
        );
        for bad in corrupt_lines
            .iter()
            .copied()
            .chain(std::iter::once(deep_attr.as_str()))
        {
            assert!(
                !is_skippable_non_operator_line(bad),
                "corrupt line must not bypass parse_record: {bad}"
            );
            assert!(crate::audit::parse_record(bad).is_err());
        }

        // End-to-end Follower check: corrupt traffic.flow produces output.gap.
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("audit");
        fs::write(&path, []).unwrap();
        let mut follower = Follower::new(path.clone(), crate::audit::Settings::default());
        let mut file = File::options().append(true).open(&path).unwrap();
        writeln!(file, "{valid_flow}").unwrap();
        let read_valid = follower.read();
        assert!(read_valid.records.is_empty());
        assert!(read_valid.gap.is_none());

        writeln!(file, "{}", corrupt_lines[0]).unwrap();
        let read_corrupt = follower.read();
        assert!(read_corrupt.records.is_empty());
        assert!(
            read_corrupt.gap.is_some(),
            "corrupt traffic.flow line must surface output.gap"
        );
    }
}
