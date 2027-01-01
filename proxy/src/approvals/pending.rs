//! Host-owned pending requests. Audit events describe this authority; they do
//! not create it. Policy and gateway stores still own every permission effect.

use std::{
    fs::OpenOptions, os::unix::fs::OpenOptionsExt, path::PathBuf, sync::Arc, time::Duration,
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Result, invalid};
use crate::{
    audit::{Event, Writer},
    policy::Policy,
};

pub mod attention;
pub mod context;
pub mod coord;
pub mod delegation;
pub mod diagnostics;
mod explanation;
mod gateway;
pub mod policy_assessment;
pub mod policy_change;
pub mod policy_snapshot;
pub mod results;
pub mod route_challenge;
pub use explanation::{explain, explain_policy_changes};
pub use gateway::{bind_agent_request, bind_risky};

const STORED_PENDING_ROWS: &str =
    "SELECT record FROM approvals WHERE status='pending' ORDER BY rowid";

#[derive(Clone)]
pub struct Store {
    path: PathBuf,
    pub session_id: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OptionScope {
    pub id: String,
    pub effect: String,
    pub session_id: Option<String>,
    pub parameters: Value,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    #[serde(deserialize_with = "crate::policy::deserialize_json_value")]
    pub action: Value,
    pub revision: String,
    pub method: String,
    pub scheme: String,
    pub port: Option<u16>,
    /// Traffic or action correlation, without raw query or bearer values.
    /// The host's action separately states the actual permission scope.
    pub resource_digest: String,
    pub options: Vec<OptionScope>,
    pub expires_at: Option<String>,
    pub credential_bindings: std::collections::BTreeMap<String, String>,
}

impl Authority {
    pub fn selected_option(&self, option: Option<&str>) -> Option<&OptionScope> {
        match option {
            Some(id) => self.options.iter().find(|option| option.id == id),
            None if self.options.len() == 1 => self.options.first(),
            None if self.action["kind"] == "gateway_route" => {
                self.options.iter().find(|option| option.id == "once")
            }
            None if self.action["kind"] == "contract_binding" => self
                .options
                .iter()
                .find(|option| option.id == "persistent")
                .or_else(|| {
                    let creds: Vec<&OptionScope> = self
                        .options
                        .iter()
                        .filter(|option| option.id.starts_with("bind_credential:"))
                        .collect();
                    (creds.len() == 1).then(|| creds[0])
                }),
            None => self.options.iter().find(|option| option.id == "persistent"),
        }
    }

    #[doc(hidden)]
    pub fn material(&self) -> Value {
        let mut material = json!(self);
        if self.action["kind"] == "policy_change" {
            // This owner's retention deadline is frozen by the first exact
            // equivalent submission, never extended by another request.
            material["expires_at"] = Value::Null;
        }
        // Coalesce the permission effect. Incidental paths, query strings or
        // methods must not produce repeated attention for the same reusable
        // network/credential permission. Keep the first observation in the
        // immutable record. Gateway method/path remain in its typed action;
        // a route grant does not bind query/body payloads.
        // Older canonical records predate current-run authority. Keep their
        // original digest and operator recovery semantics unchanged.
        if !self.action["run"].is_null() {
            match self.action["kind"].as_str() {
                Some("network_allow") => {
                    material["method"] = self.action["network_action"].clone();
                    material["resource_digest"] = Value::Null;
                    material["scheme"] = Value::Null;
                }
                Some("credential_allow" | "gateway_route") => {
                    material["resource_digest"] = Value::Null;
                    material["scheme"] = Value::Null;
                    material["port"] = Value::Null;
                    if self.action["kind"] == "credential_allow" {
                        material["method"] = Value::Null;
                    }
                }
                _ => {}
            }
        }
        if let Some(options) = material["options"].as_array_mut() {
            for option in options.iter_mut() {
                if let Some(fields) = option.as_object_mut() {
                    fields.shift_remove("effect");
                }
            }
            options.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        }
        material
    }
}

pub(super) fn run_option(effect: &str) -> OptionScope {
    OptionScope {
        id: "run".into(),
        effect: effect.into(),
        session_id: None,
        parameters: Value::Null,
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub approval_id: String,
    pub request_id: String,
    pub authority: Authority,
    pub authority_digest: String,
    pub(crate) created_at: i64,
    pub status: String,
    pub option: Option<String>,
    pub result: Value,
    pub untrusted_reason_text: Option<String>,
    pub request_count: u64,
    pub last_requested_at: i64,
    pub(crate) decided_at: Option<i64>,
    pub attention: std::collections::BTreeMap<String, attention::Delivery>,
    #[serde(default)]
    pub(crate) reviewer_delivery: std::collections::BTreeMap<String, String>,
    pub(crate) result_delivery: results::Delivery,
    #[serde(
        default,
        skip_serializing_if = "crate::approvals::pending::zero_diagnostic_calls"
    )]
    pub diagnostic_calls: u32,
}

fn zero_diagnostic_calls(value: &u32) -> bool {
    *value == 0
}

/// Sort object keys recursively. Presentation order cannot change equivalence.
fn canonical(value: &Value) -> Value {
    match value {
        Value::Object(fields) => {
            let sorted: std::collections::BTreeMap<_, _> = fields.iter().collect();
            Value::Object(
                sorted
                    .into_iter()
                    .map(|(k, v)| (k.clone(), canonical(v)))
                    .collect(),
            )
        }
        Value::Array(values) => Value::Array(values.iter().map(canonical).collect()),
        _ => value.clone(),
    }
}

pub fn digest(value: &Value) -> String {
    let mut ordered = canonical(value);
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&ordered).expect("JSON value"));
    crate::credentials::wipe_json(&mut ordered);
    ring::digest::digest(&ring::digest::SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(super) fn unavailable(_: impl std::fmt::Display) -> super::ApprovalError {
    super::ApprovalError {
        kind: super::ErrorKind::Io,
        message:
            "pending approval state unavailable; inspect policy and approval before deciding again"
                .into(),
    }
}

pub use safeyolo_coord_client::request_ids::valid_approval_id as valid_id;

pub(crate) fn normalized_expiry(value: &str) -> String {
    crate::policy::parse_expiry(value)
        .filter(|_| crate::policy::expiry_has_offset(value))
        .and_then(|expiry| {
            expiry
                .to_offset(time::UtcOffset::UTC)
                .format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| "invalid".into())
}

fn expired_at(expires_at: Option<&str>, now: time::OffsetDateTime) -> bool {
    expires_at
        .is_some_and(|value| crate::policy::parse_expiry(value).is_none_or(|expiry| now >= expiry))
}

impl Store {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            path,
            session_id: uuid::Uuid::new_v4().to_string(),
        }
    }

    pub(crate) fn initialize(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)?;
        let connection = self.connect()?;
        connection.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS approvals (
               approval_id TEXT PRIMARY KEY, authority_digest TEXT NOT NULL,
               status TEXT NOT NULL, record TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS approvals_pending_status ON approvals(status) WHERE status='pending';
             CREATE INDEX IF NOT EXISTS equivalent_pending ON approvals(authority_digest, status);
             CREATE INDEX IF NOT EXISTS approvals_host_operation_run
               ON approvals(json_extract(record,'$.authority.action.run.run_id'))
               WHERE json_extract(record,'$.authority.action.kind')='host_operation';
             CREATE INDEX IF NOT EXISTS approvals_with_task_attempts
               ON approvals(json_type(record,'$.result.task_action_attempts'))
               WHERE json_type(record,'$.result.task_action_attempts')='object';
             CREATE TABLE IF NOT EXISTS approval_requests (
               request_id TEXT PRIMARY KEY, approval_id TEXT NOT NULL REFERENCES approvals(approval_id));
             CREATE TABLE IF NOT EXISTS policy_snapshots (
               approval_id TEXT PRIMARY KEY REFERENCES approvals(approval_id), record TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS approval_context (
               approval_id TEXT PRIMARY KEY REFERENCES approvals(approval_id), record TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS approval_attention (
               approval_id TEXT NOT NULL,
               recipient TEXT NOT NULL, agent_id TEXT NOT NULL,
               authority_digest TEXT NOT NULL, attempted_at INTEGER NOT NULL,
               PRIMARY KEY(approval_id, recipient));
             CREATE INDEX IF NOT EXISTS approvals_project_revision
               ON approvals(status, json_extract(record,'$.authority.action.project_revision'))
               WHERE json_extract(record,'$.authority.action.project_revision') IS NOT NULL;
             CREATE INDEX IF NOT EXISTS approval_attention_time ON approval_attention(attempted_at);
             CREATE INDEX IF NOT EXISTS approval_attention_equivalent ON approval_attention(authority_digest, recipient);"
        ).map_err(unavailable)?;
        Ok(())
    }

    fn connect(&self) -> Result<Connection> {
        // Reads never create or reconstruct missing authority from a log.
        let connection =
            Connection::open_with_flags(&self.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(unavailable)?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(unavailable)?;
        connection
            .execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")
            .map_err(unavailable)?;
        Ok(connection)
    }

    pub fn submit(
        &self,
        authority: Authority,
        request_id: &str,
        policy: &Policy,
    ) -> Result<Record> {
        let outcomes = super::outcome_port::default_outcomes();
        self.submit_with(authority, request_id, policy, outcomes.as_ref())
    }

    #[doc(hidden)]
    pub fn submit_with(
        &self,
        authority: Authority,
        request_id: &str,
        policy: &Policy,
        outcomes: &dyn super::outcome_port::ApprovalOutcomePort,
    ) -> Result<Record> {
        self.submit_retained_with(authority, request_id, policy, "pending", None, outcomes)
    }

    #[doc(hidden)]
    pub fn submit_status(
        &self,
        authority: Authority,
        request_id: &str,
        policy: &Policy,
        initial_status: &str,
    ) -> Result<Record> {
        let outcomes = super::outcome_port::default_outcomes();
        self.submit_status_with(
            authority,
            request_id,
            policy,
            initial_status,
            outcomes.as_ref(),
        )
    }

    #[doc(hidden)]
    pub fn submit_status_with(
        &self,
        authority: Authority,
        request_id: &str,
        policy: &Policy,
        initial_status: &str,
        outcomes: &dyn super::outcome_port::ApprovalOutcomePort,
    ) -> Result<Record> {
        self.submit_retained_with(
            authority,
            request_id,
            policy,
            initial_status,
            None,
            outcomes,
        )
    }

    fn submit_retained(
        &self,
        authority: Authority,
        request_id: &str,
        policy: &Policy,
        initial_status: &str,
        retained_policy: Option<&str>,
    ) -> Result<Record> {
        let outcomes = super::outcome_port::default_outcomes();
        self.submit_retained_with(
            authority,
            request_id,
            policy,
            initial_status,
            retained_policy,
            outcomes.as_ref(),
        )
    }

    fn submit_retained_with(
        &self,
        mut authority: Authority,
        request_id: &str,
        policy: &Policy,
        initial_status: &str,
        retained_policy: Option<&str>,
        outcomes: &dyn super::outcome_port::ApprovalOutcomePort,
    ) -> Result<Record> {
        let mut connection = self.connect()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;
        if let Some(record) = read(&transaction, request_id)? {
            // The deadline is generated by this owner, not supplied by the
            // caller. Freeze it inside the submission transaction so concurrent
            // identical collaboration retries reuse the first exact lifetime.
            if authority.action["kind"] == "coord_collaboration" {
                authority.expires_at = record.authority.expires_at.clone();
            }
            if record.authority.material() != authority.material() {
                return Err(invalid(
                    "changed request requires a new traffic request and approval",
                ));
            }
            return Ok(record);
        }
        let authority_digest = digest(&authority.material());
        let mut statement = transaction
            .prepare("SELECT record FROM approvals WHERE authority_digest=?1 ORDER BY rowid DESC")
            .map_err(unavailable)?;
        let records = statement
            .query_map([&authority_digest], |row| row.get::<_, String>(0))
            .map_err(unavailable)?;
        let mut selected = None;
        for record in records {
            let record = decode_record(&record.map_err(unavailable)?)?;
            if record.authority.material() == authority.material() {
                let status = record.current_status_with(policy, outcomes)?;
                if status == "pending" || (initial_status == "challenged" && status == "challenged")
                {
                    selected = Some(record);
                    break;
                }
            }
        }
        drop(statement);
        let mut record = selected.unwrap_or_else(|| Record {
            approval_id: format!("apr-{}", uuid::Uuid::new_v4().simple()),
            request_id: request_id.into(),
            authority,
            authority_digest,
            created_at: time::OffsetDateTime::now_utc().unix_timestamp(),
            status: initial_status.into(),
            option: None,
            result: Value::Null,
            untrusted_reason_text: None,
            request_count: 0,
            last_requested_at: 0,
            decided_at: None,
            attention: Default::default(),
            reviewer_delivery: Default::default(),
            result_delivery: results::Delivery::new(),
            diagnostic_calls: 0,
        });
        record.request_count = record.request_count.saturating_add(1);
        record.last_requested_at = time::OffsetDateTime::now_utc().unix_timestamp();
        save(&transaction, &record)?;
        if let Some(encoded) = retained_policy {
            transaction
                .execute(
                    "INSERT INTO policy_snapshots VALUES (?1,?2) ON CONFLICT(approval_id) DO NOTHING",
                    params![record.approval_id, encoded],
                )
                .map_err(unavailable)?;
        }
        transaction
            .execute(
                "INSERT INTO approval_requests VALUES (?1,?2)",
                params![request_id, record.approval_id],
            )
            .map_err(unavailable)?;
        transaction.commit().map_err(unavailable)?;
        Ok(record)
    }

    pub fn get(&self, id: &str) -> Result<Option<Record>> {
        read(&self.connect()?, id)
    }

    /// Attention is deduplicated by complete authority, including after a
    /// refusal. A fresh traffic request can stay pending without repeatedly
    /// waking a reviewer for the same run and permission. Canonical list and
    /// ordinary operator decisions remain available.
    pub(crate) fn claim_reviewer_delivery(
        &self,
        id: &str,
        reviewer: &str,
        policy: &Policy,
        outcomes: &dyn super::outcome_port::ApprovalOutcomePort,
    ) -> Result<bool> {
        self.claim_attention_with(id, &format!("reviewer:{reviewer}"), policy, outcomes)
    }

    #[cfg(all(any(test, feature = "runtime-tests"), target_os = "linux"))]
    #[doc(hidden)]
    pub fn list(&self) -> Result<Vec<Record>> {
        let connection = self.connect()?;
        let mut statement = connection
            .prepare("SELECT record FROM approvals ORDER BY rowid")
            .map_err(unavailable)?;
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(unavailable)?
            .map(|row| decode_record(&row.map_err(unavailable)?))
            .collect()
    }

    pub fn challenged(&self, authority: &str) -> Result<Option<Record>> {
        let encoded: Option<String> = self.connect()?.query_row(
            "SELECT record FROM approvals WHERE authority_digest=?1 AND status='challenged' ORDER BY rowid LIMIT 1",
            [authority], |row| row.get(0),
        ).optional().map_err(unavailable)?;
        encoded.map(|row| decode_record(&row)).transpose()
    }

    pub fn host_operation_history(
        &self,
        run: &crate::host_runs::AgentRun,
        request_id: &str,
    ) -> Result<(Vec<Record>, usize)> {
        let connection = self.connect()?;
        let mut query = connection.prepare(
            "SELECT record FROM approvals WHERE json_extract(record,'$.authority.action.kind')='host_operation'
             AND json_extract(record,'$.authority.action.run.run_id')=?1 ORDER BY rowid",
        ).map_err(unavailable)?;
        let mut rows = query.query([&run.run_id]).map_err(unavailable)?;
        let mut recent = std::collections::VecDeque::with_capacity(16);
        let mut omitted = 0;
        let identity = json!(run);
        while let Some(row) = rows.next().map_err(unavailable)? {
            let record = decode_record(&row.get::<_, String>(0).map_err(unavailable)?)?;
            let action = &record.authority.action;
            if action["run"] == identity && action["request"]["request_id"] != request_id {
                if recent.len() == 16 {
                    recent.pop_front();
                    omitted += 1;
                }
                recent.push_back(record);
            }
        }
        Ok((recent.into(), omitted))
    }

    /// Reserve a model attempt in the existing approval transaction before
    /// sending data. A new request ID cannot reset an unresolved episode;
    /// a completed check ends that episode without erasing its history.
    pub fn reserve_task_action_attempt(
        &self,
        authority: &str,
        key: &str,
        limit: u32,
    ) -> Result<bool> {
        let mut connection = self.connect()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;
        let mut selected = None;
        let mut used = 0u64;
        {
            // Merge both candidate sets in episode order. An attempt can belong
            // to a different authority, including the completion that resets
            // this budget. A fresh challenge may have no attempt object yet.
            let mut statement = transaction.prepare(
                "SELECT rowid,record FROM approvals WHERE authority_digest=?1 AND status='challenged'
                 AND json_type(record,'$.result.task_action_attempts') IS NOT 'object'
                 UNION ALL SELECT rowid,record FROM approvals
                 WHERE json_type(record,'$.result.task_action_attempts')='object' ORDER BY 1 DESC",
            ).map_err(unavailable)?;
            let rows = statement
                .query_map([authority], |row| row.get::<_, String>(1))
                .map_err(unavailable)?;
            for row in rows {
                let record = decode_record(&row.map_err(unavailable)?)?;
                let count = record.result["task_action_attempts"][key]
                    .as_u64()
                    .unwrap_or(0);
                // Only a successful record for this exact budget ends the
                // episode. Older challenged records cannot reopen it.
                if count > 0 && record.status == "completed" {
                    // DOC: docs/policy-checks.md
                    break;
                }
                used = used.saturating_add(count);
                if record.authority_digest == authority && record.status == "challenged" {
                    selected = Some(record);
                }
            }
        }
        let Some(mut record) = selected else {
            return Ok(false);
        };
        if used >= u64::from(limit) {
            return Ok(false);
        }
        if !record.result.is_object() {
            record.result = json!({});
        }
        if !record.result["task_action_attempts"].is_object() {
            record.result["task_action_attempts"] = json!({});
        }
        let count = record.result["task_action_attempts"][key]
            .as_u64()
            .unwrap_or(0);
        record.result["task_action_attempts"][key] = json!(count + 1);
        save(&transaction, &record)?;
        transaction.commit().map_err(unavailable)?;
        Ok(true)
    }

    /// Shared host recovery uses the same current view as the operator API.
    /// Retain one record at a time rather than a second pending-work store.
    pub fn for_each_pending_view(
        &self,
        writer: &Writer,
        policy: &Policy,
        state: Option<&crate::RuntimeState>,
        mut visit: impl FnMut(Value),
    ) -> Result<()> {
        self.for_each_stored_pending(|record| {
            let view = current_view(writer, policy, record, state)?;
            if view["status"] == "pending" {
                visit(view);
            }
            Ok(())
        })
    }

    pub fn instance_backlog(
        &self,
        writer: &Writer,
        policy: &Policy,
        state: &crate::RuntimeState,
    ) -> Result<Value> {
        let mut approvals = 0_u64;
        let mut jobs = 0_u64;
        self.for_each_pending_view(writer, policy, Some(state), |view| {
            approvals += 1;
            if view["action"]["action_id"] == "work.job" {
                jobs += 1;
            }
        })?;
        let running: i64 = self
            .connect()?
            .query_row(
                "SELECT count(*) FROM approvals WHERE status='approved'
             AND json_extract(record, '$.authority.action.action_id')=?1
             AND json_extract(record, '$.result.status')='starting'
             AND json_extract(record, '$.result.execution_session_id')=?2",
                params!["work.job", self.session_id],
                |row| row.get(0),
            )
            .map_err(unavailable)?;
        Ok(
            json!({"pending_approvals":approvals,"work_jobs_waiting_for_approval":jobs,
            "work_jobs_with_execution_in_progress":running}),
        )
    }

    fn for_each_stored_pending(&self, mut visit: impl FnMut(&Record) -> Result<()>) -> Result<()> {
        let connection = self.connect()?;
        // Only a stored pending row can still appear pending. Saved authority,
        // expiry and supersession can still remove it from this list.
        let mut statement = connection
            .prepare(STORED_PENDING_ROWS)
            .map_err(unavailable)?;
        let mut rows = statement.query([]).map_err(unavailable)?;
        while let Some(row) = rows.next().map_err(unavailable)? {
            let record = decode_record(&row.get::<_, String>(0).map_err(unavailable)?)?;
            visit(&record)?;
        }
        Ok(())
    }

    pub(crate) fn pending_fingerprint(
        &self,
        writer: &Writer,
        policy: &Policy,
        state: &crate::RuntimeState,
    ) -> Result<[u8; 32]> {
        let connection = self.connect()?;
        // Approval rows survive resolution. Their insertion high-water mark
        // catches a request seen only by an attachment snapshot during an
        // audit outage. Read it first so concurrent creation stays due for
        // the next host check; unchanged stores still leave viewers quiet.
        let committed: i64 = connection
            .query_row("SELECT coalesce(max(rowid),0) FROM approvals", [], |row| {
                row.get(0)
            })
            .map_err(unavailable)?;
        let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
        hash.update(&committed.to_be_bytes());
        self.for_each_pending_view(writer, policy, Some(state), |view| {
            hash.update(
                serde_json::to_string(&view)
                    .expect("JSON approval view")
                    .as_bytes(),
            );
        })?;
        Ok(hash.finish().as_ref().try_into().expect("SHA256 size"))
    }

    /// The database serializes competing resolvers. A policy commit also stores
    /// its receipt beside the effect. A restart after that commit can finish the
    /// receipt without creating a second grant, even when the audit was lost.
    pub fn decide(
        &self,
        id: &str,
        resolve: impl FnOnce(&mut Record) -> Result<()>,
    ) -> Result<Option<Record>> {
        let mut connection = self.connect()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;
        let Some(mut record) = read(&transaction, id)? else {
            return Ok(None);
        };
        let status = record.status.clone();
        resolve(&mut record)?;
        if record.status != status && record.status != "pending" {
            record.decided_at = Some(time::OffsetDateTime::now_utc().unix_timestamp());
        }
        save(&transaction, &record)?;
        transaction.commit().map_err(unavailable)?;
        Ok(Some(record))
    }
}

fn read(connection: &Connection, id: &str) -> Result<Option<Record>> {
    let encoded: Option<String> = connection
        .query_row(
            "SELECT record FROM approvals WHERE approval_id=?1 OR approval_id=(
           SELECT approval_id FROM approval_requests WHERE request_id=?1)",
            [id],
            |row| row.get(0),
        )
        .optional()
        .map_err(unavailable)?;
    encoded.map(|encoded| decode_record(&encoded)).transpose()
}

fn decode_record(encoded: &str) -> Result<Record> {
    let record: Record = serde_json::from_str(encoded).map_err(unavailable)?;
    if digest(&record.authority.material()) != record.authority_digest {
        return Err(invalid(
            "approval authority is inconsistent; no decision was made",
        ));
    }
    Ok(record)
}

fn save(connection: &Connection, record: &Record) -> Result<()> {
    connection
        .execute(
            "INSERT INTO approvals VALUES (?1,?2,?3,?4) ON CONFLICT(approval_id)
           DO UPDATE SET status=excluded.status, record=excluded.record",
            params![
                record.approval_id,
                record.authority_digest,
                record.status,
                serde_json::to_string(record).map_err(unavailable)?
            ],
        )
        .map_err(unavailable)?;
    Ok(())
}

impl Record {
    pub fn approval_id(&self) -> &str {
        &self.approval_id
    }

    fn expired(&self) -> bool {
        expired_at(
            self.authority.expires_at.as_deref(),
            time::OffsetDateTime::now_utc(),
        )
    }

    #[doc(hidden)]
    pub fn current_status(&self, policy: &Policy) -> Result<String> {
        let outcomes = super::outcome_port::default_outcomes();
        self.current_status_with(policy, outcomes.as_ref())
    }

    pub fn current_status_with(
        &self,
        policy: &Policy,
        outcomes: &dyn super::outcome_port::ApprovalOutcomePort,
    ) -> Result<String> {
        if !matches!(self.status.as_str(), "pending" | "challenged") {
            return Ok(self.status.clone());
        }
        if self.committed(policy)?.is_some() {
            return Ok("approved".into());
        }
        if self.expired() {
            return Ok("expired".into());
        }
        let action = &self.authority.action;
        if self.status == "pending"
            && route_challenge::is_challenge(self)
            && !crate::policy::checks::challenges::evidence_current(policy, self)
        {
            return Ok("superseded".into());
        }
        if action["kind"] == "policy_change" {
            let current = action["initiator"] == "operator"
                || serde_json::from_value::<crate::host_runs::AgentRun>(action["run"].clone())
                    .is_ok_and(|run| run.current(policy));
            return Ok(if current { &self.status } else { "superseded" }.into());
        }
        if policy.evidence_agent_id(action["agent"].as_str().unwrap_or(""))
            != action["agent_id"].as_str()
            || revision_with(outcomes, policy, action).as_deref()
                != Some(self.authority.revision.as_str())
        {
            return Ok("superseded".into());
        }
        if !action["run"].is_null() {
            let run: crate::host_runs::AgentRun =
                serde_json::from_value(action["run"].clone()).map_err(unavailable)?;
            if !run.current(policy) {
                return Ok("superseded".into());
            }
        }
        Ok(self.status.clone())
    }

    pub fn committed(&self, policy: &Policy) -> Result<Option<Value>> {
        if matches!(
            self.authority.action["kind"].as_str(),
            Some("policy_snapshot" | "policy_change")
        ) {
            // Disclosure has no policy effect or authored policy receipt.
            // Only its canonical human decision can release private source.
            return Ok(None);
        }
        let Some(result) = policy.approval_result(&self.approval_id).map_err(invalid)? else {
            return Ok(None);
        };
        if result["authority_digest"] != self.authority_digest
            || !result["option"]
                .as_str()
                .is_some_and(|id| self.authority.options.iter().any(|option| option.id == id))
            || !result["result"].is_object()
        {
            return Err(invalid(
                "approval receipt has different authority; no decision was made",
            ));
        }
        Ok(Some(result))
    }

    pub fn view(&self, policy: &Policy) -> Result<Value> {
        let outcomes = super::outcome_port::default_outcomes();
        self.view_with(policy, outcomes.as_ref())
    }

    pub(crate) fn view_with(
        &self,
        policy: &Policy,
        outcomes: &dyn super::outcome_port::ApprovalOutcomePort,
    ) -> Result<Value> {
        let receipt = if self.status == "pending" {
            self.committed(policy)?
        } else {
            None
        };
        let chosen = receipt
            .as_ref()
            .and_then(|value| value["option"].as_str())
            .or(self.option.as_deref());
        let result = receipt
            .as_ref()
            .map(|value| &value["result"])
            .unwrap_or(&self.result);
        let mut options = self.authority.options.clone();
        if self.authority.action["kind"] == "diagnostic_disclosure" {
            let grant = result
                .get("diagnostic_selection")
                .or_else(|| result.get("disclosure"))
                .unwrap_or(&self.authority.action["grant"]);
            let scope =
                serde_json::from_value(grant["diagnostics"].clone()).map_err(unavailable)?;
            for option in &mut options {
                if option.id == "diagnostics" {
                    option.effect = diagnostics::disclosure_effect(&scope);
                }
            }
        }
        let effect = chosen
            .and_then(|id| options.iter().find(|option| option.id == id))
            .or_else(|| options.first())
            .map(|option| option.effect.as_str())
            .unwrap_or(
                "No approval option is available. Configure a credential and make a new request.",
            );
        let action_kind = outcomes.classify_operator_action(&self.authority.action["action_id"]);
        let (event, approval_type) = match self.authority.action["kind"].as_str() {
            Some("network_allow") => ("security.network_guard", "network_egress"),
            Some("credential_allow") => ("security.credential_guard", "credential"),
            Some("gateway_route") => ("gateway.risky_route", "gateway_risky_route"),
            Some("host_operation") => ("gateway.host_escalated", "gateway_route"),
            Some("service_authorize") => ("gateway.request_access", "service"),
            Some("operator_action") => (
                "agent.operator_action_requested",
                match action_kind {
                    super::outcome_port::OperatorActionKind::WebPublish => "web_publish",
                    kind if kind.is_diagnostic() => "diagnostic",
                    _ => "desktop_present",
                },
            ),
            Some("signal_response") => ("ops.signal_response_requested", "signal_response"),
            Some("diagnostic_disclosure") => ("agent.diagnostic_access_requested", "diagnostic"),
            Some("policy_snapshot") => ("agent.policy_snapshot_requested", "policy_snapshot"),
            Some("policy_change") => ("agent.policy_change_submitted", "policy_change"),
            Some("coord_access" | "coord_collaboration") => {
                ("coord.access_requested", "coord_room")
            }
            _ => ("gateway.contract_binding_requested", "contract_binding"),
        };
        let target = if self.authority.action["kind"] == "policy_change" {
            self.authority.action["base"]["instance_id"]
                .as_str()
                .unwrap_or("")
        } else if action_kind == super::outcome_port::OperatorActionKind::ServiceTriage {
            self.authority.action["parameters"]["unit"]
                .as_str()
                .unwrap_or("")
        } else if action_kind == super::outcome_port::OperatorActionKind::HostHealth {
            "SafeYOLO host"
        } else {
            self.authority
                .action
                .get("host")
                .or_else(|| self.authority.action.get("service"))
                .or_else(|| self.authority.action.get("room_name"))
                .or_else(|| {
                    self.authority
                        .action
                        .get("snapshot")
                        .and_then(|snapshot| snapshot.get("instance_id"))
                })
                .or_else(|| self.authority.action.get("agent_id"))
                .and_then(Value::as_str)
                .unwrap_or("")
        };
        let status = self.current_status_with(policy, outcomes)?;
        let mut view = json!({"approval_id":self.approval_id,"request_id":self.request_id,
            "status":status,"created_at":self.created_at,
            "action":self.authority.action,"authority":self.authority,
            "agent":self.authority.action["agent"],
            "host":self.authority.action["host"],"event":event,
            "summary":options.first().map(|option| option.effect.as_str()).unwrap_or(effect),
            "approval":{"required":status == "pending",
                "target":target,"approval_type":approval_type,"key":self.approval_id,
                "scope_hint":{"agent_id":self.authority.action["agent_id"],"port":self.authority.port}},
            "details":{"service":self.authority.action["service"],"method":self.authority.method,"path":self.authority.action["path"]},
            "authority_digest":self.authority_digest,"options":options,
            "effect":effect,
            "option":receipt.as_ref().map(|value| &value["option"]).unwrap_or(&json!(self.option)),
            "result":result});
        view["reviewer_delivery"] = json!(self.reviewer_delivery);
        if route_challenge::is_exception(self) {
            view["event"] = json!("gateway.route_escalated");
            view["approval"]["approval_type"] = json!("gateway_route");
            view["guidance"] = route_challenge::guidance(policy, self);
        }
        if self.authority.action["kind"] == "host_operation" {
            view["guidance"] = json!({"scope":"Only the exact native invocation in this record. Current target grants, task, credentials, policy and required evidence remain necessary.",
                "reconsideration":"Abandon or revise the invocation privately before requesting eligible escalation. Approval never executes or retries it."});
        }
        if !self.authority.action["prepared_assessment"].is_null() {
            view["assessment"] = self.authority.action["prepared_assessment"].clone();
        }
        if let Some(reason) = &self.untrusted_reason_text {
            view["untrusted_reason_text"] = json!(reason);
        }
        if self.authority.action["kind"] == "network_allow" {
            view["details"]["network_action"] = self.authority.action.clone();
            if let Some(reason) = &self.untrusted_reason_text {
                view["details"]["untrusted_reason_text"] = json!(reason);
            }
        }
        if self.authority.action["kind"] == "operator_action" {
            view["details"]["untrusted_reason_text"] = json!(self.untrusted_reason_text);
            view["details"]["browser_url"] =
                self.authority.action["parameters"]["browser_url"].clone();
            view["details"]["presentation"] = self.authority.action["presentation"].clone();
            view["details"]["ttl_seconds"] =
                self.authority.action["parameters"]["ttl_seconds"].clone();
        }
        Ok(view)
    }

    pub(crate) fn receipt(&self) -> Value {
        json!({"authority_digest":self.authority_digest,"option":self.option,"result":self.result})
    }
}

pub fn save_receipt(document: &mut toml_edit::DocumentMut, record: &Record) -> Result<()> {
    document["approval_results"][&record.approval_id] =
        toml_edit::value(serde_json::to_string(&record.receipt()).map_err(unavailable)?);
    Ok(())
}

pub fn revision(policy: &Policy, action: &Value) -> Option<String> {
    let outcomes = super::outcome_port::default_outcomes();
    revision_with(outcomes.as_ref(), policy, action)
}

pub(crate) fn revision_with(
    outcomes: &dyn super::outcome_port::ApprovalOutcomePort,
    policy: &Policy,
    action: &Value,
) -> Option<String> {
    if action["kind"] == "host_operation" {
        outcomes.host_operation_revision(policy, action)
    } else if action["kind"] == "signal_response" {
        outcomes.signal_response_revision(policy, action)
    } else if action["kind"] == "diagnostic_disclosure" {
        diagnostics::revision(policy, action)
    } else if action["kind"] == "policy_change" {
        (policy.evidence_agent_id(action["agent"].as_str()?) == action["agent_id"].as_str()
            || action["initiator"] == "operator")
            .then(|| action["basis_revision"].as_str().map(str::to_owned))
            .flatten()
    } else if action["kind"] == "policy_snapshot" {
        (policy.evidence_agent_id(action["agent"].as_str()?) == action["agent_id"].as_str()
            && policy
                .native_source_text()
                .map(crate::policy::snapshot::source_revision)
                .as_deref()
                == action["snapshot"]["active_source_revision"].as_str())
        .then(|| action["basis_revision"].as_str().map(str::to_owned))
        .flatten()
    } else if action["kind"] == "operator_action" {
        Some(digest(&json!({"action_id":action["action_id"],
            "configuration_revision":action["configuration_revision"],
            "agent_id":policy.evidence_agent_id(action["agent"].as_str()?)?})))
    } else if action["kind"] == "coord_collaboration" {
        outcomes.coord_collaboration_revision(policy, action)
    } else if action["kind"] == "coord_access" {
        Some(digest(&outcomes.coord_access_room_basis(
            policy,
            action["room_id"].as_str()?,
        )?))
    } else if action["kind"] == "network_allow" {
        policy.network_action_revision(action["agent"].as_str()?)
    } else {
        let revision = policy.approval_revision(
            action["agent"].as_str()?,
            action["kind"].as_str()?,
            action["service"].as_str(),
        )?;
        if action["route_exception"] == true {
            if !crate::policy::checks::challenges::current(policy, action) {
                return None;
            }
            Some(digest(&json!({"policy":revision,
                "control_update":crate::policy::checks::challenges::binding(policy,action),
                "destination_service":policy.gateway()?.canonical_gateway()["host_map"][action["host"].as_str()?]})))
        } else {
            Some(revision)
        }
    }
}

/// Called at the reached enforcement hook, before publishing a pending response.
pub async fn bind_network(
    writer: &Writer,
    policy: &Arc<Policy>,
    event: &mut Event,
    request: &crate::policy::NetworkRequest<'_>,
    scheme: &str,
    guard: Option<&crate::credential_guard::CredentialGuard>,
) -> Result<Option<Record>> {
    if policy.native_controls().is_none() {
        return Ok(None);
    }
    let Some(action) = event
        .details
        .as_object()
        .and_then(|fields| fields.get("network_action"))
    else {
        // Name-only listeners retain their original 428 and direct policy
        // controls. They cannot bind an assisted action to a durable agent.
        return Ok(None);
    };
    let action = action.json().map_err(unavailable)?;
    let guard = guard.ok_or_else(|| invalid("request binding unavailable"))?;
    let effect = event.summary.clone();
    let authority = Authority {
        revision: revision(policy, &action)
            .ok_or_else(|| invalid("approval revision unavailable"))?,
        action,
        method: request.method.into(),
        scheme: scheme.into(),
        port: request.port,
        resource_digest: guard.approval_resource(request.path),
        options: vec![
            OptionScope {
                id: "persistent".into(),
                effect,
                session_id: None,
                parameters: Value::Null,
            },
            run_option(
                "Run-bound reusable network access to this destination, port and request/CONNECT action. Existing budgets and all other controls remain. An already-admitted opaque tunnel may continue after revocation.",
            ),
        ],
        expires_at: None,
        credential_bindings: Default::default(),
    };
    let store = writer.approvals().clone();
    let current_policy = Arc::clone(policy);
    let request_id = event
        .request_id
        .clone()
        .ok_or_else(|| invalid("traffic identity unavailable"))?;
    let record =
        tokio::task::spawn_blocking(move || store.submit(authority, &request_id, &current_policy))
            .await
            .map_err(unavailable)??;
    annotate(event, &record);
    Ok(Some(record))
}

// Keep trusted ingress identity separate from the observed request and policy.
#[allow(clippy::too_many_arguments)]
pub async fn bind_credentials(
    run: Option<&crate::host_runs::AgentRun>,
    writer: &Writer,
    policy: &Arc<Policy>,
    events: &mut [Event],
    request: &crate::policy::NetworkRequest<'_>,
    scheme: &str,
    pending_response: bool,
    guard: &crate::credential_guard::CredentialGuard,
) -> Result<Option<Record>> {
    if policy.native_controls().is_none() || !pending_response {
        return Ok(None);
    }
    let requested: Vec<_> = events
        .iter()
        .filter(|event| {
            event.approval.as_ref().is_some_and(|approval| {
                approval.required
                    && approval.approval_type == crate::audit::ApprovalType::Credential
            })
        })
        .collect();
    let Some(first) = requested.first() else {
        return Ok(None);
    };
    let Some(agent) = first.agent.as_deref() else {
        return Ok(None);
    };
    let Some(agent_id) = policy.evidence_agent_id(agent) else {
        return Ok(None);
    };
    let request_id = first
        .request_id
        .clone()
        .ok_or_else(|| invalid("traffic identity unavailable"))?;
    let mut credentials: Vec<_> = requested
        .iter()
        .filter_map(|event| event.approval.as_ref().map(|approval| approval.key.clone()))
        .collect();
    credentials.sort();
    credentials.dedup();
    if credentials
        .iter()
        .any(|key| !key.starts_with("hmac:") || key.len() <= 5)
    {
        return Err(invalid("credential fingerprint unavailable"));
    }
    let mut credential_observations = Vec::new();
    for event in &requested {
        if let Some(approval) = &event.approval {
            let hint = approval
                .scope_hint
                .json()
                .map_err(|error| invalid(error.to_string()))?;
            credential_observations.push(json!({"fingerprint":approval.key,"rule":hint["rule"],"credential_type":hint["credential_type"],"header":hint["header"]}));
        }
    }
    credential_observations.sort_by_key(Value::to_string);
    credential_observations.dedup();
    let action = json!({"kind":"credential_allow","agent":agent,"agent_id":agent_id,
        "run":run,"host":request.host,"credentials":credentials,"credential_observations":credential_observations});
    let effect = format!(
        "Allow {} to send these credential fingerprints to {} until explicitly removed. Existing network rules still apply.",
        crate::network_guard::sanitize(agent),
        crate::network_guard::sanitize(request.host)
    );
    let authority = Authority {
        revision: revision(policy, &action)
            .ok_or_else(|| invalid("credential policy revision unavailable"))?,
        action,
        method: request.method.into(),
        scheme: scheme.into(),
        port: request.port,
        resource_digest: guard.approval_resource(request.path),
        options: vec![
            OptionScope {
                id: "persistent".into(),
                effect,
                session_id: None,
                parameters: Value::Null,
            },
            run_option(
                "Allow only the worker's current run to send these exact fingerprints to this destination. All ports, methods and paths at this host are included. Network and service controls remain. This does not change persistent per-agent credential policy.",
            ),
        ],
        expires_at: None,
        credential_bindings: Default::default(),
    };
    let store = writer.approvals().clone();
    let current_policy = Arc::clone(policy);
    let record =
        tokio::task::spawn_blocking(move || store.submit(authority, &request_id, &current_policy))
            .await
            .map_err(unavailable)??;
    for event in events {
        if event
            .approval
            .as_ref()
            .is_some_and(|approval| approval.required)
        {
            annotate(event, &record);
        }
    }
    Ok(Some(record))
}

pub(crate) fn annotate(event: &mut Event, record: &Record) {
    if let crate::circuits::CircuitValue::Object(fields) = &mut event.details {
        fields.insert("approval_id".into(), json!(record.approval_id).into());
        fields.insert(
            "authority_digest".into(),
            json!(record.authority_digest).into(),
        );
    }
}

pub fn correlate_credential(policy: &Policy, event: &mut Event) {
    if event.decision != Some(crate::audit::Decision::Allow) {
        return;
    }
    let Some(host) = event.host.as_deref() else {
        return;
    };
    let agent = event.agent.as_deref();
    if let crate::circuits::CircuitValue::Object(fields) = &mut event.details {
        let id = fields
            .get("fingerprint")
            .and_then(|value| value.json().ok())
            .and_then(|value| {
                value
                    .as_str()
                    .and_then(|fingerprint| policy.credential_approval(agent, host, fingerprint))
                    .map(str::to_owned)
            });
        if let Some(id) = id {
            fields.insert("approval_id".into(), json!(id).into());
        }
    }
}

pub fn lookup(writer: &Writer, id: &str) -> Result<Option<Record>> {
    if writer.approvals_enabled() || id.starts_with("apr-") {
        writer.approvals().get(id)
    } else {
        Ok(None)
    }
}

pub fn current_view(
    writer: &Writer,
    policy: &Policy,
    record: &Record,
    state: Option<&crate::RuntimeState>,
) -> Result<Value> {
    if record.authority.action["kind"] == "policy_change" {
        return policy_change::view(writer, policy, record);
    }
    if record.authority.action["kind"] == "policy_snapshot" {
        return policy_snapshot::approval_view(writer, policy, record, state);
    }
    let outcomes = super::outcome_port::for_state(state);
    let mut view = record.view_with(policy, outcomes.as_ref())?;
    view["request_history"] = writer.approvals().request_history(record)?;
    view["attention"] = json!(record.attention);
    view["result_delivery"] = record.result_delivery.view();
    if record.authority.action["kind"] == "diagnostic_disclosure" {
        let instance = policy
            .identity_root()
            .and_then(|root| outcomes.peer_support_instance_id(root));
        let disclosure = policy.support_grants().remove(&record.approval_id);
        let active = disclosure.as_ref().is_some_and(|grant| {
            grant.active()
                && instance.as_deref() == Some(grant.instance_id.as_str())
                && policy.evidence_agent_id(&grant.support.name)
                    == Some(grant.support.agent_id.as_str())
                && grant
                    .targets
                    .iter()
                    .all(|a| policy.evidence_agent_id(&a.name) == Some(a.agent_id.as_str()))
        });
        view["effective_access"] = json!({"active":active,"disclosure":disclosure,"next_action":"A canonical decision is recorded history. Current host-held disclosure, identity, expiry and retention govern each diagnostic read."});
    }
    if view["status"] == "pending"
        && record.authority.action["kind"] == "operator_action"
        && state.is_some_and(|state| {
            !outcomes.operator_action_configuration_current(state, &record.authority.action)
        })
    {
        view["status"] = json!("superseded");
    }
    let runtime = state
        .map(|state| {
            state
                .read()
                .map(|runtime| runtime.clone())
                .map_err(|_| invalid("runtime unavailable"))
        })
        .transpose()?;
    if matches!(view["status"].as_str(), Some("pending" | "challenged"))
        && let Some(runtime) = runtime.as_deref()
        && !gateway::credentials_current(runtime, record)?
    {
        view["status"] = json!("superseded");
    }
    if record.authority.action["kind"] == "host_operation" {
        let credentials_current = runtime
            .as_deref()
            .map(|runtime| gateway::credentials_current(runtime, record))
            .transpose()?
            .unwrap_or(false);
        let current = runtime.as_deref().is_some_and(|runtime| {
            let Some(policy) = runtime.policy.as_ref() else {
                return false;
            };
            outcomes.host_operation_principal_current(runtime, policy, &record.authority.action)
                && revision_with(outcomes.as_ref(), policy, &record.authority.action).as_deref()
                    == Some(record.authority.revision.as_str())
                && crate::policy::checks::challenges::evidence_current(policy, record)
                && credentials_current
        });
        view["admission_active"] = json!(view["status"] == "approved" && current);
        view["target_observation"] =
            json!("not_observed; target admission rechecks its current authority");
    }
    for (saved, option) in record
        .authority
        .options
        .iter()
        .zip(view["options"].as_array_mut().into_iter().flatten())
        .filter(|_| record.status == "pending")
    {
        let missing_run = matches!(saved.id.as_str(), "run" | "delegated_once")
            && !serde_json::from_value::<crate::host_runs::AgentRun>(
                record.authority.action["run"].clone(),
            )
            .is_ok_and(|run| run.current(policy));
        let expired = saved
            .session_id
            .as_ref()
            .is_some_and(|id| id != &writer.approvals().session_id)
            || expired_at(
                saved.parameters["expires_at"].as_str(),
                time::OffsetDateTime::now_utc(),
            )
            || (record.authority.action["kind"] == "coord_collaboration" && record.expired());
        option["status"] = if missing_run {
            json!("superseded")
        } else if expired {
            json!("expired")
        } else if let Some(runtime) = runtime.as_deref() {
            if gateway::option_current(runtime, saved)? {
                json!("available")
            } else {
                json!("superseded")
            }
        } else {
            json!("available")
        };
    }
    view["approval"]["required"] = json!(view["status"] == "pending");
    if record.authority.action["kind"] == "operator_action"
        && view["result"]["status"] == "starting"
        && view["result"]["execution_session_id"].as_str() != Some(&writer.approvals().session_id)
    {
        view["result"]["status"] = json!("outcome_unknown");
        view["result"]["diagnostic"] = json!({
            "code":"preview_execution_interrupted","message":"The preview execution was interrupted. The operator must inspect the preview before a new request; SafeYolo did not replay it.","graph":"triage-desktop-preview"});
    }
    // Policy publication locks the grant store before the runtime. Release
    // this runtime read before inspecting that store in the same order.
    let gateway_grants = runtime
        .as_deref()
        .and_then(|runtime| runtime.gateway_grants.clone());
    let service_credentials_current = if view["status"] == "approved"
        && (matches!(
            record.authority.action["kind"].as_str(),
            Some("service_authorize" | "contract_binding")
        ) || route_challenge::is_exception(record))
    {
        runtime
            .as_deref()
            .map(|runtime| gateway::credentials_current(runtime, record))
            .transpose()?
            .unwrap_or(false)
    } else {
        true
    };
    if record.authority.action["prepared_assessment"].is_object()
        && let Some(runtime) = runtime.as_deref()
    {
        match route_challenge::assessment(runtime, policy, &record.authority.action) {
            Ok(current) => {
                view["assessment_changed"] = json!(
                    current["input_revision"]
                        != record.authority.action["prepared_assessment"]["input_revision"]
                );
                view["assessment"] = current.clone();
                if route_challenge::is_exception(record) {
                    if current["model"].is_object() {
                        view["guidance"]["alternatives"] = current["alternatives"].clone();
                    }
                    view["guidance"]["assessment"] = current;
                }
                if matches!(view["status"].as_str(), Some("pending" | "challenged"))
                    && view["assessment_changed"] == true
                {
                    view["status"] = json!("superseded");
                }
            }
            Err(_) if view["status"] == "superseded" => {
                // Removed service inputs must not make an obsolete request
                // hide other pending decisions. Its fixed action retains the
                // recorded assessment; this is no current assessment or grant.
                view["assessment"] = json!({"availability":"unavailable",
                    "message":"Current assessment is unavailable for this superseded request. Its request details retain the recorded assessment."});
            }
            Err(error) => return Err(error),
        }
    }
    drop(runtime);
    if view["status"] == "approved" && view["result"].get("issued_access").is_some() {
        let issued: crate::policy::delegation::IssuedAccess =
            serde_json::from_value(view["result"]["issued_access"].clone()).map_err(unavailable)?;
        let effective = if issued.action["kind"] == "gateway_route" {
            match gateway_grants {
                Some(ref store) => store
                    .list_grants_for_agent(
                        &issued.beneficiary.agent,
                        time::OffsetDateTime::now_utc(),
                    )?
                    .into_iter()
                    .filter(|entry| {
                        !entry.expired && view["result"]["grant_id"] == entry.grant.grant_id
                    })
                    .filter_map(|entry| {
                        serde_json::from_str::<crate::policy::delegation::IssuedAccess>(
                            entry.grant.delegated.as_deref()?,
                        )
                        .ok()
                    })
                    .find(|current| current.same_scope_as(&issued)),
                None => None,
            }
        } else {
            issued.current_policy_grant(policy)
        };
        let active = effective.as_ref().is_some_and(|current| {
            current.active(policy)
                && (current.action["kind"] != "coord_access"
                    || outcomes.coord_access_issued_effective(policy, current))
        });
        if let Some(current) = effective.as_ref().filter(|current| *current != &issued) {
            view["effective_grant_expires_at"] = json!(current.expires_at);
        }
        let remaining_calls =
            outcomes.operator_action_remaining_calls(&issued.action, record.diagnostic_calls);
        if let Some(remaining) = remaining_calls {
            view["remaining_calls"] = json!(remaining);
        }
        view["grant_active"] =
            json!(active && service_credentials_current && remaining_calls != Some(0));
        if issued.action["kind"] == "operator_action"
            && !outcomes
                .classify_operator_action(&issued.action["action_id"])
                .is_diagnostic()
        {
            let current = state.and_then(|state| {
                outcomes.desktop_presentation_source_state(
                    state,
                    &issued.action,
                    &issued.approval_id,
                )
            });
            view["grant_active"] = match current {
                Some((active, expiry)) => {
                    if let Some(expiry) = expiry {
                        view["effective_grant_expires_at"] = json!(expiry);
                    }
                    if view["result"]["status"] == "started" && !active {
                        view["result"]["status"] = json!(if expired_at(
                            issued.expires_at.as_deref(),
                            time::OffsetDateTime::now_utc()
                        ) {
                            "expired"
                        } else {
                            "revoked"
                        });
                    }
                    json!(active)
                }
                None => Value::Null,
            };
            view["result"]["preview_active"] = view["grant_active"].clone();
        }
        if policy
            .approval_result(&record.approval_id)
            .map_err(invalid)?
            .is_none()
        {
            view["status"] = json!("activation_unconfirmed");
            view["activation_status"] = json!(
                "The saved decision is recoverable, but active permission cannot be confirmed. Inspect policy show and the canonical grant before policy repair or another decision. No external request is replayed."
            );
        }
    }
    if view["status"] == "approved"
        && view["result"].get("issued_access").is_none()
        && let Some(raw_binding) = view["result"].get("work_binding")
        && let Ok(binding) =
            serde_json::from_value::<crate::coord_rooms::work::WorkBinding>(raw_binding.clone())
    {
        let mut active = binding.is_active(policy);
        if active && record.authority.action["kind"] == "gateway_route" {
            let now = time::OffsetDateTime::now_utc();
            active = gateway_grants.as_ref().is_some_and(|store| {
                store
                    .list_grants_for_agent(
                        record.authority.action["agent"].as_str().unwrap_or(""),
                        now,
                    )
                    .ok()
                    .is_some_and(|entries| {
                        entries.iter().any(|entry| {
                            !entry.expired
                                && view["result"]["grant_id"] == entry.grant.grant_id
                                && entry.grant.work_binding.as_ref() == Some(&binding)
                        })
                    })
            });
        }
        view["grant_active"] = json!(active);
    }
    if view["status"] == "approved" && record.authority.action["kind"] == "coord_collaboration" {
        let participants = outcomes.coord_collaboration_active_participants(
            policy,
            record.authority.action["room_id"]
                .as_str()
                .ok_or_else(|| unavailable("room unavailable"))?,
        )?;
        view["grant_active"] = json!(!participants.is_empty());
        view["active_participant_ids"] = json!(participants);
    }
    if view["status"] == "pending"
        && matches!(
            record.authority.action["kind"].as_str(),
            Some(
                "gateway_route"
                    | "network_allow"
                    | "credential_allow"
                    | "contract_binding"
                    | "service_authorize"
            )
        )
        && let Some(agent_id) = record.authority.action["agent_id"].as_str()
    {
        let active_work = crate::coord_rooms::work::active_work_for_agent(policy, agent_id);
        if !active_work.is_empty() {
            view["active_work"] = json!(active_work);
        }
    }
    if let Ok(record_json) = serde_json::to_value(
        crate::decision_assessment::assess_approval_record(policy, &view),
    ) {
        view["decision_record"] = record_json;
    }
    Ok(view)
}

pub fn inspect(
    writer: &Writer,
    policy: &Policy,
    record: &Record,
    state: Option<&crate::RuntimeState>,
) -> Result<Value> {
    let mut view = if record.authority.action["kind"] == "policy_change" {
        policy_change::operator_view(
            state.ok_or_else(|| invalid("policy review owner unavailable"))?,
            writer,
            &record.approval_id,
        )?
    } else {
        current_view(writer, policy, record, state)?
    };
    if record.authority.action["kind"] == "operator_action"
        && view["result"]["status"] == "started"
        && let Some(state) = state
        && let Some(preview) =
            super::outcome_port::for_state(Some(state)).operator_action_preview(state, record, true)
    {
        view["operator_preview"] = preview;
    }
    let mut event = Event::new(
        "admin.approval_inspected",
        crate::audit::Kind::Admin,
        crate::audit::Severity::Low,
        format!("Approval {} inspected", record.approval_id),
    );
    event.request_id = Some(record.request_id.clone());
    event.agent = record.authority.action["agent"].as_str().map(str::to_owned);
    event.details =
        json!({"approval_id":record.approval_id,"authority_digest":record.authority_digest,
        "status":view["status"]})
        .into();
    if writer.emit(event).is_err() {
        view["audit_status"] = json!("inspection audit unavailable");
    }
    Ok(view)
}

fn active_policy(state: &crate::RuntimeState) -> Result<std::sync::Arc<Policy>> {
    crate::active_policy(state).map_err(|error| invalid(error.to_string()))
}

pub(crate) fn issued_credentials_current(
    runtime: &crate::Runtime,
    grant: &crate::policy::delegation::IssuedAccess,
) -> bool {
    if grant.action["kind"] != "service_authorize" && grant.action["route_exception"] != true {
        return true;
    }
    runtime
        .audit
        .approvals()
        .get(&grant.approval_id)
        .ok()
        .flatten()
        .is_some_and(|record| gateway::credentials_current(runtime, &record).unwrap_or(false))
}

/// Deliberate policy writes can recover a committed receipt before editing.
/// This document is not a source of current reviewer permission.
pub fn saved_policy(state: &crate::RuntimeState, policy: &Policy) -> Result<Policy> {
    let path = state
        .read()
        .map_err(|_| invalid("runtime unavailable"))?
        .config
        .policy_file
        .clone()
        .ok_or_else(|| invalid("policy unavailable"))?;
    let source = zeroize::Zeroizing::new(std::fs::read_to_string(&path).map_err(unavailable)?);
    policy
        .reload_native_source(&source, &path)
        .map_err(unavailable)
}

pub fn check_active(state: &crate::RuntimeState, record: &Record) -> Result<bool> {
    let runtime = state
        .read()
        .map_err(|_| invalid("runtime unavailable"))?
        .clone();
    let policy = runtime
        .policy
        .as_ref()
        .ok_or_else(|| invalid("active policy unavailable"))?;
    let grants = if record.authority.action["prepared_assessment"].is_object() {
        runtime
            .gateway_grants
            .as_ref()
            .ok_or_else(|| invalid("gateway grant store unavailable"))?
            .list_grants(time::OffsetDateTime::now_utc())?
            .into_iter()
            .map(|entry| entry.grant)
            .collect()
    } else {
        Vec::new()
    };
    Ok(matches!(
        record
            .current_status_with(policy, runtime.approval_outcomes().as_ref())?
            .as_str(),
        "pending" | "challenged"
    ) && gateway::credentials_current(&runtime, record)?
        && route_challenge::assessment_current(policy, record, &grants)?)
}

pub(crate) fn check_saved(
    state: &crate::RuntimeState,
    source: &str,
    record: &Record,
) -> Result<bool> {
    let grants = if record.authority.action["prepared_assessment"].is_object() {
        let store = state
            .read()
            .map_err(|_| invalid("runtime unavailable"))?
            .gateway_grants
            .clone()
            .ok_or_else(|| invalid("gateway grant store unavailable"))?;
        store
            .list_grants(time::OffsetDateTime::now_utc())?
            .into_iter()
            .map(|entry| entry.grant)
            .collect()
    } else {
        Vec::new()
    };
    check_saved_grants(state, source, record, &grants)
}

/// Grant transactions already own the grant mutex. Use their canonical state
/// instead of recursively locking the store during the final approval check.
pub(crate) fn check_saved_grants(
    state: &crate::RuntimeState,
    source: &str,
    record: &Record,
    grants: &[crate::grants::Grant],
) -> Result<bool> {
    let runtime = state
        .read()
        .map_err(|_| invalid("runtime unavailable"))?
        .clone();
    let policy = runtime
        .policy
        .as_ref()
        .ok_or_else(|| invalid("active policy unavailable"))?;
    let path = runtime
        .config
        .policy_file
        .as_ref()
        .ok_or_else(|| invalid("policy unavailable"))?;
    let saved = policy
        .reload_native_source(source, path)
        .map_err(|_| invalid("saved policy unavailable"))?;
    if let Some(issued) = record.result.get("issued_access") {
        let issued: crate::policy::delegation::IssuedAccess =
            serde_json::from_value(issued.clone()).map_err(unavailable)?;
        if !issued.active_snapshot(policy) {
            return Ok(false);
        }
    }
    let outcomes = runtime.approval_outcomes().as_ref();
    Ok(matches!(
        record.current_status_with(policy, outcomes)?.as_str(),
        "pending" | "challenged"
    ) && matches!(
        record.current_status_with(&saved, outcomes)?.as_str(),
        "pending" | "challenged"
    ) && gateway::credentials_current(&runtime, record)?
        && route_challenge::assessment_current(policy, record, grants)?
        && route_challenge::assessment_current(&saved, record, grants)?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RequestedLifetime {
    Default,
    Never,
    Until(time::OffsetDateTime),
    ForWork(String),
}

fn parse_requested_lifetime(
    expires_at: Option<&str>,
    work_id: Option<&str>,
    decision: super::network_action::Decision,
) -> Result<RequestedLifetime> {
    if expires_at.is_some() && work_id.is_some() {
        return Err(invalid("specify either expires_at or work_id, not both"));
    }
    if let Some(raw_work_id) = work_id {
        if !matches!(decision, super::network_action::Decision::Approve) {
            return Err(invalid("work_id applies only to approve decisions"));
        }
        let trimmed = raw_work_id.trim();
        if trimmed.is_empty() {
            return Err(invalid("work_id must be nonempty"));
        }
        return Ok(RequestedLifetime::ForWork(trimmed.to_owned()));
    }
    let Some(raw) = expires_at else {
        return Ok(RequestedLifetime::Default);
    };
    if !matches!(decision, super::network_action::Decision::Approve) {
        return Err(invalid("expires_at applies only to approve decisions"));
    }
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("never") {
        return Ok(RequestedLifetime::Never);
    }
    let parsed = crate::policy::parse_expiry(trimmed)
        .filter(|_| crate::policy::expiry_has_offset(trimmed))
        .ok_or_else(|| {
            invalid("expires_at must be an RFC 3339 timestamp with offset, or \"never\"")
        })?;
    if parsed <= time::OffsetDateTime::now_utc() {
        return Err(invalid("expires_at must be in the future"));
    }
    Ok(RequestedLifetime::Until(parsed))
}

fn format_utc_expiry(dt: time::OffsetDateTime) -> Result<String> {
    dt.to_offset(time::UtcOffset::UTC)
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| invalid("expiry timestamp outside supported range"))
}

fn work_binding_toml_value(binding: &crate::coord_rooms::work::WorkBinding) -> toml_edit::Value {
    let mut table = toml_edit::InlineTable::new();
    table.insert("work_id", toml_edit::Value::from(binding.work_id.as_str()));
    table.insert("room_id", toml_edit::Value::from(binding.room_id.as_str()));
    table.insert(
        "agent_id",
        toml_edit::Value::from(binding.agent_id.as_str()),
    );
    table.insert(
        "claim_generation",
        toml_edit::Value::from(binding.claim_generation),
    );
    table.insert("was_claimed", toml_edit::Value::from(binding.was_claimed));
    toml_edit::Value::InlineTable(table)
}

fn issue_standing_timed_access(
    policy: &Policy,
    record: &Record,
    expires_at: String,
) -> Result<crate::policy::delegation::IssuedAccess> {
    let action = &record.authority.action;
    let agent = action["agent"]
        .as_str()
        .ok_or_else(|| invalid("agent unavailable"))?;
    let agent_id = action["agent_id"]
        .as_str()
        .ok_or_else(|| invalid("agent identity unavailable"))?;
    let beneficiary = serde_json::from_value::<crate::host_runs::AgentRun>(action["run"].clone())
        .unwrap_or_else(|_| crate::host_runs::AgentRun {
            agent: agent.to_owned(),
            agent_id: agent_id.to_owned(),
            run_id: "0".repeat(32),
        });
    let policy_revision = revision(policy, action)
        .ok_or_else(|| invalid("policy revision unavailable for timed grant"))?;
    let issued = crate::policy::delegation::IssuedAccess {
        delegation: String::new(),
        delegation_revision: String::new(),
        reviewer: crate::policy::delegation::Reviewer {
            name: "operator".into(),
            agent_id: "operator".into(),
            instance_id: None,
            peer_epoch: None,
        },
        beneficiary,
        approval_id: record.approval_id.clone(),
        policy_revision,
        action: action.clone(),
        expires_at: Some(expires_at),
        option: "timed".into(),
        work_binding: None,
    };
    issued.validate().map_err(|e| invalid(e.to_string()))?;
    Ok(issued)
}

fn issue_standing_work_access(
    policy: &Policy,
    record: &Record,
    binding: crate::coord_rooms::work::WorkBinding,
) -> Result<crate::policy::delegation::IssuedAccess> {
    let action = &record.authority.action;
    let agent = action["agent"]
        .as_str()
        .ok_or_else(|| invalid("agent unavailable"))?;
    let agent_id = action["agent_id"]
        .as_str()
        .ok_or_else(|| invalid("agent identity unavailable"))?;
    let beneficiary = serde_json::from_value::<crate::host_runs::AgentRun>(action["run"].clone())
        .unwrap_or_else(|_| crate::host_runs::AgentRun {
            agent: agent.to_owned(),
            agent_id: agent_id.to_owned(),
            run_id: "0".repeat(32),
        });
    let policy_revision = revision(policy, action)
        .ok_or_else(|| invalid("policy revision unavailable for work-scoped grant"))?;
    let issued = crate::policy::delegation::IssuedAccess {
        delegation: String::new(),
        delegation_revision: String::new(),
        reviewer: crate::policy::delegation::Reviewer {
            name: "operator".into(),
            agent_id: "operator".into(),
            instance_id: None,
            peer_epoch: None,
        },
        beneficiary,
        approval_id: record.approval_id.clone(),
        policy_revision,
        action: action.clone(),
        expires_at: None,
        option: "work".into(),
        work_binding: Some(binding),
    };
    issued.validate().map_err(|e| invalid(e.to_string()))?;
    Ok(issued)
}

pub fn resolve(
    state: &crate::RuntimeState,
    writer: &Writer,
    id: &str,
    decision: super::network_action::Decision,
    option: Option<&str>,
    expected_selection_revision: Option<&str>,
) -> Result<Option<(u16, Value)>> {
    resolve_with_lifetime(
        state,
        writer,
        id,
        decision,
        option,
        expected_selection_revision,
        None,
        None,
    )
}

pub fn resolve_with_expiry(
    state: &crate::RuntimeState,
    writer: &Writer,
    id: &str,
    decision: super::network_action::Decision,
    option: Option<&str>,
    expected_selection_revision: Option<&str>,
    expires_at: Option<&str>,
) -> Result<Option<(u16, Value)>> {
    resolve_with_lifetime(
        state,
        writer,
        id,
        decision,
        option,
        expected_selection_revision,
        expires_at,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_with_lifetime(
    state: &crate::RuntimeState,
    writer: &Writer,
    id: &str,
    decision: super::network_action::Decision,
    option: Option<&str>,
    expected_selection_revision: Option<&str>,
    expires_at: Option<&str>,
    work_id: Option<&str>,
) -> Result<Option<(u16, Value)>> {
    resolve_as_with_lifetime(
        state,
        writer,
        id,
        decision,
        option,
        expected_selection_revision,
        None,
        expires_at,
        work_id,
    )
}

pub fn resolve_as(
    state: &crate::RuntimeState,
    writer: &Writer,
    id: &str,
    decision: super::network_action::Decision,
    option: Option<&str>,
    expected_selection_revision: Option<&str>,
    reviewer: Option<(&crate::peer_support::Caller, &str)>,
) -> Result<Option<(u16, Value)>> {
    resolve_as_with_lifetime(
        state,
        writer,
        id,
        decision,
        option,
        expected_selection_revision,
        reviewer,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_as_with_lifetime(
    state: &crate::RuntimeState,
    writer: &Writer,
    id: &str,
    decision: super::network_action::Decision,
    option: Option<&str>,
    expected_selection_revision: Option<&str>,
    reviewer: Option<(&crate::peer_support::Caller, &str)>,
    expires_at: Option<&str>,
    work_id: Option<&str>,
) -> Result<Option<(u16, Value)>> {
    let requested_lifetime = parse_requested_lifetime(expires_at, work_id, decision)?;
    if reviewer.is_some() && requested_lifetime != RequestedLifetime::Default {
        return Err(invalid("delegated reviewers cannot override grant expiry"));
    }
    let outcomes = super::outcome_port::for_state(Some(state));
    match lookup(writer, id)? {
        Some(record) if record.authority.action["kind"] == "signal_response" => {
            if requested_lifetime != RequestedLifetime::Default {
                return Err(invalid(
                    "custom expiry is not supported for this approval type",
                ));
            }
            if option.is_some_and(|option| option != "once") {
                return Err(invalid("select this signal response's fixed once option"));
            }
            return outcomes
                .resolve_signal_response(state, writer, id, decision, reviewer.is_some())
                .map(Some);
        }
        Some(record) if record.authority.action["kind"] == "policy_change" => {
            if requested_lifetime != RequestedLifetime::Default {
                return Err(invalid(
                    "custom expiry is not supported for this approval type",
                ));
            }
            return policy_change::resolve(state, writer, id, decision, option, reviewer).map(Some);
        }
        Some(record) if record.authority.action["kind"] == "policy_snapshot" => {
            if requested_lifetime != RequestedLifetime::Default {
                return Err(invalid(
                    "custom expiry is not supported for this approval type",
                ));
            }
            return policy_snapshot::resolve(state, writer, id, decision, option, reviewer)
                .map(Some);
        }
        Some(record) if record.authority.action["kind"] == "operator_action" => {
            if requested_lifetime != RequestedLifetime::Default {
                return Err(invalid(
                    "custom expiry is not supported for this approval type",
                ));
            }
            let delegated = reviewer
                .map(|(caller, name)| {
                    serde_json::to_value(caller).map(|caller| {
                        super::outcome_port::DelegationReviewer {
                            caller,
                            delegation: name.to_owned(),
                        }
                    })
                })
                .transpose()
                .map_err(unavailable)?;
            return outcomes
                .resolve_operator_action(state, writer, id, decision, option, delegated.as_ref())
                .map(Some);
        }
        Some(_) => {}
        None => return Ok(None),
    }
    let mut changed = false;
    let selected = writer.approvals().decide(id, |record| {
        let policy = active_policy(state)?;
        if matches!(record.authority.action["kind"].as_str(), Some("coord_collaboration" | "diagnostic_disclosure")) && reviewer.is_some() {
            return Err(invalid("this disclosure requires an operator decision"));
        }
        let delegated = reviewer
            .map(|(reviewer, name)| {
                delegation::authorize(
                    &policy,
                    record,
                    reviewer,
                    name,
                    option.unwrap_or("run"),
                    outcomes.as_ref(),
                )
            })
            .transpose()?;
        if record.status != "pending" { return Ok(()); }
        if let Some(receipt) = record.committed(&policy)? {
            record.status = "approved".into();
            record.option = receipt["option"].as_str().map(str::to_owned);
            record.result = receipt["result"].clone();
            return Ok(());
        }
        // Only approvals that write policy inspect saved recovery evidence.
        // A receipt can predate an unrelated activation or a lost DB commit.
        let saved = if matches!(decision, super::network_action::Decision::Approve)
            && record.authority.action["kind"] != "host_operation" {
            Some(saved_policy(state, &policy)?)
        } else { None };
        if let Some(receipt) = saved.as_ref().map(|saved| record.committed(saved)).transpose()?.flatten() {
            record.status = "approved".into();
            record.option = receipt["option"].as_str().map(str::to_owned);
            record.result = receipt["result"].clone();
            return Ok(());
        }
        record.status = record.current_status_with(&policy, outcomes.as_ref())?;
        if record.status != "pending" { return Ok(()); }
        let runtime = state.read().map_err(|_| invalid("runtime unavailable"))?.clone();
        let credentials_current = gateway::credentials_current(&runtime, record)?;
        let assessment_current = if record.authority.action["prepared_assessment"].is_object() {
            let current = route_challenge::assessment(&runtime,&policy,&record.authority.action)?;
            current["input_revision"] == record.authority.action["prepared_assessment"]["input_revision"]
        } else { true };
        drop(runtime);
        if !credentials_current || !assessment_current {
            record.status = "superseded".into();
            return Ok(());
        }
        if matches!(decision, super::network_action::Decision::Reject) {
            record.status = "rejected".into();
            record.result = json!({"permission_changed":false});
            changed = true;
            return Ok(());
        }
        let selected = record.authority.selected_option(option)
            .ok_or_else(|| invalid("select one of this approval's fixed options"))?;
        if selected.session_id.as_ref().is_some_and(|id| id != &writer.approvals().session_id) {
            return Err(invalid("the selected session expired; make a new request"));
        }
        record.option = Some(selected.id.clone());
        if record.authority.action["kind"] == "host_operation" {
            if requested_lifetime != RequestedLifetime::Default {
                return Err(invalid("custom expiry is not supported for this approval type"));
            }
            if selected.id != "exact" || !crate::policy::checks::challenges::evidence_current(&policy, record)
            { return Err(invalid("exact host invocation requires current adopted check evidence")); }
            outcomes.verify_host_operation_principal(state, &policy, &record.authority.action)?;
            record.status = "approved".into();
            record.result["admission_allowed"] = json!(true);
            record.result["permission_changed"] = json!(false);
            record.result["lifetime"] = json!("exact_operation_id");
            changed = true;
            return Ok(());
        }
        let saved = saved.as_ref().ok_or_else(|| invalid("policy edit unavailable"))?;
        if record.authority.action["kind"] == "diagnostic_disclosure" {
            if requested_lifetime != RequestedLifetime::Default {
                return Err(invalid("custom expiry is not supported for this approval type"));
            }
            diagnostics::issue(state, record, expected_selection_revision)?;
            changed = true;
            return Ok(());
        }
        if record.authority.action["kind"] == "coord_collaboration" {
            if requested_lifetime != RequestedLifetime::Default {
                return Err(invalid("custom expiry is not supported for this approval type"));
            }
            record.result = json!({"permission_changed":true,"room_id":record.authority.action["room_id"],
                "room_name":record.authority.action["room_name"],"expires_at":record.authority.expires_at});
            outcomes.prepare_coord_collaboration(&policy, record)?;
            crate::edit_native_policy(state,true,|source| {
                if !check_saved(state,source,record)? { return Err(invalid("collaboration authority changed before commit")); }
                let (mut document,context) = crate::policy::parse_toml_for_edit(source).map_err(unavailable)?;
                save_receipt(&mut document,record)?;
                Ok(((),crate::policy::restore_large_toml_integers(&document.to_string(),&context)))
            }).map_err(|_|invalid("collaboration activation could not be confirmed; inspect the canonical decision before retrying"))?;
            record.status = "approved".into(); changed = true;
            return Ok(());
        }
        if matches!(selected.id.as_str(), "run" | "delegated_once") {
            if requested_lifetime != RequestedLifetime::Default {
                return Err(invalid("custom expiry is not supported with run-scoped options"));
            }
            let mut issued = match delegated {
                Some(issued) => issued,
                None => delegation::issue(&policy, record, "", None, &selected.id)?,
            };
            if record.authority.action["kind"] == "coord_access" {
                issued = outcomes.prepare_coord_membership(&policy, saved, record, &issued)?;
            }
            // The grant transaction revalidates the completed challenge evidence.
            record.result["permission_changed"] = json!(true);
            record.result["issued_access"] = json!(issued);
            record.result["lifetime"] = json!("worker_run");
            if record.authority.action["kind"] == "coord_access" {
                record.result["decider"] = match reviewer {
                    Some((run, name)) => json!({"kind":"agent","run":run,"delegation":name}),
                    None => json!({"kind":"operator"}),
                };
            }
            if record.authority.action["kind"] != "gateway_route" {
                let action = record.authority.action.clone();
                crate::edit_native_policy(state, true, |source| {
                    if !check_saved(state, source, record)? { return Err(invalid("approval or delegation changed before commit")); }
                    let (mut document, context) = crate::policy::parse_toml_for_edit(source).map_err(unavailable)?;
                    let kind = match action["kind"].as_str() { Some("network_allow") => "network_grants", Some("credential_allow") => "credential_grants", Some("service_authorize") => "service_grants", Some("contract_binding") => "binding_grants", Some("coord_access") => "coord_grants", _ => return Err(invalid("unsupported run permission")) };
                    document["agents"][action["agent"].as_str().ok_or_else(|| invalid("agent unavailable"))?][kind][&record.approval_id] = toml_edit::value(serde_json::to_string(&issued).map_err(unavailable)?);
                    save_receipt(&mut document, record)?;
                    Ok(((), crate::policy::restore_large_toml_integers(&document.to_string(), &context)))
                }).map_err(|_| invalid("run permission could not be confirmed; inspect the canonical decision before retrying"))?;
                record.status = "approved".into(); changed = true;
                return Ok(());
            }
        }
        let parameters = selected.parameters.clone();
        let runtime = state.read().map_err(|_| invalid("runtime unavailable"))?.clone();
        let option_current = gateway::option_current(&runtime, selected)?;
        drop(runtime);
        if !option_current { return Err(invalid("the selected credential option expired or changed; make a new request")); }
        let action = record.authority.action.clone();
        let resolved_work_binding = match &requested_lifetime {
            RequestedLifetime::ForWork(work_id) => {
                let agent_id = action["agent_id"]
                    .as_str()
                    .filter(|id| !id.is_empty())
                    .ok_or_else(|| invalid("agent identity unavailable for work-scoped grant"))?;
                Some(
                    crate::coord_rooms::work::bind_work_for_agent(&policy, work_id, agent_id)
                        .map_err(invalid)?,
                )
            }
            _ => None,
        };
        if action["kind"] == "contract_binding" {
            let authorize_capability = parameters["authorize_capability"]
                .as_bool()
                .unwrap_or(false);
            let credential = parameters["credential"].as_str().unwrap_or("");
            let ephemeral_binding = if let Some(binding) = resolved_work_binding {
                let issued = issue_standing_work_access(&policy, record, binding.clone())?;
                Some((
                    "work",
                    issued,
                    Some(binding),
                    None,
                    "work-scoped binding could not be confirmed; inspect the canonical decision before retrying",
                ))
            } else if let RequestedLifetime::Until(until) = requested_lifetime {
                let expires_str = format_utc_expiry(until)?;
                let issued = issue_standing_timed_access(&policy, record, expires_str.clone())?;
                Some((
                    "timed",
                    issued,
                    None,
                    Some(expires_str),
                    "timed binding could not be confirmed; inspect the canonical decision before retrying",
                ))
            } else {
                None
            };
            if let Some((lifetime_label, mut issued, work_binding, expires_str, err_msg)) =
                ephemeral_binding
            {
                if authorize_capability {
                    issued.action["authorize_capability"] = json!(true);
                    issued.action["credential"] = json!(credential);
                    if !credential.is_empty()
                        && let Some(binding_digest) = parameters["credential_binding"].as_str()
                    {
                        issued.action["credential_binding"] = json!(binding_digest);
                    }
                    issued.validate().map_err(|e| invalid(e.to_string()))?;
                }
                record.result = json!({
                    "permission_changed": true,
                    "lifetime": lifetime_label,
                    "issued_access": issued,
                });
                if let Some(binding) = &work_binding {
                    record.result["work_binding"] = json!(binding);
                }
                if let Some(expires) = &expires_str {
                    record.result["expires_at"] = json!(expires);
                }
                if authorize_capability {
                    record.result["authorized_capability"] = action["capability"].clone();
                }
                let policy_path = state
                    .read()
                    .map_err(|_| invalid("runtime unavailable"))?
                    .config
                    .policy_file
                    .clone()
                    .ok_or_else(|| invalid("policy unavailable"))?;
                crate::edit_native_policy(state, true, |source| {
                    if !check_saved(state, source, record)? {
                        record.status = "superseded".into();
                        record.result = Value::Null;
                        return Ok(((), source.to_owned()));
                    }
                    let (mut document, context) =
                        crate::policy::parse_toml_for_edit(source).map_err(unavailable)?;
                    let agent = action["agent"]
                        .as_str()
                        .ok_or_else(|| invalid("agent unavailable"))?;
                    let mut final_issued = issued.clone();
                    if authorize_capability {
                        let service = action["service"]
                            .as_str()
                            .ok_or_else(|| invalid("service unavailable"))?;
                        let capability = action["capability"]
                            .as_str()
                            .ok_or_else(|| invalid("capability unavailable"))?;
                        let host = action["host"].as_str().unwrap_or("");
                        let needs_service_entry =
                            crate::services::existing_service_capabilities(&document, agent, service)
                                .is_empty()
                                || crate::services::service_entry_is_ephemeral(
                                    &document, agent, service,
                                );
                        if needs_service_entry {
                            crate::services::add_service_capability_to_document(
                                &mut document,
                                agent,
                                service,
                                capability,
                                credential,
                                "agent",
                                host,
                                action["endpoints"].as_object(),
                            )
                            .map_err(|error| invalid(error.to_string()))?;
                            if let Some(binding) = &work_binding {
                                document["agents"][agent]["services"][service]["work_binding"] =
                                    toml_edit::Item::Value(work_binding_toml_value(binding));
                            } else if let Some(expires) = &expires_str {
                                document["agents"][agent]["services"][service]["expires_at"] =
                                    toml_edit::value(expires.as_str());
                            }
                            // Recompute policy_revision against the post-edit candidate so
                            // creating [agents.<agent>.services.<service>] does not immediately
                            // self-invalidate this binding_grant on activation (B3).
                            let candidate_toml = crate::policy::restore_large_toml_integers(
                                &document.to_string(),
                                &context,
                            );
                            let candidate = policy
                                .reload_native_source(&candidate_toml, &policy_path)
                                .map_err(|_| invalid("candidate policy could not be validated"))?;
                            final_issued.policy_revision =
                                revision(&candidate, &final_issued.action).ok_or_else(|| {
                                    invalid("policy revision unavailable for binding grant")
                                })?;
                            record.result["issued_access"] = json!(&final_issued);
                        }
                    }
                    document["agents"][agent]["binding_grants"][&record.approval_id] =
                        toml_edit::value(serde_json::to_string(&final_issued).map_err(unavailable)?);
                    save_receipt(&mut document, record)?;
                    Ok((
                        (),
                        crate::policy::restore_large_toml_integers(&document.to_string(), &context),
                    ))
                })
                .map_err(|_| invalid(err_msg))?;
                if record.status == "superseded" {
                    return Ok(());
                }
                record.status = "approved".into();
                changed = true;
                return Ok(());
            }
            let runtime = state.read().map_err(|_| invalid("runtime unavailable"))?;
            let store = runtime.gateway_grants.clone().ok_or_else(|| invalid("gateway grant store unavailable"))?;
            let registry = runtime.policy.as_deref().and_then(Policy::gateway).and_then(|gateway| gateway.registry())
                .ok_or_else(|| invalid("service catalogue unavailable"))?;
            let service = action["service"].as_str().ok_or_else(|| invalid("service unavailable"))?;
            let capability = action["capability"].as_str().ok_or_else(|| invalid("capability unavailable"))?;
            let contract = registry.services.get(service).and_then(|service| service.capabilities.get(capability))
                .and_then(|capability| capability.contract.clone()).ok_or_else(|| invalid("contract unavailable"))?;
            let binding = crate::contracts::ContractBinding {
                binding_id:String::new(), agent:action["agent"].as_str().unwrap_or("").into(),
                service:service.into(),capability:capability.into(),template:action["template"].as_str().unwrap_or("").into(),
                bound_values:serde_json::from_value(action["bindings"].clone()).map_err(unavailable)?,
                grantable_operations:serde_json::from_value(action["grantable_operations"].clone()).map_err(unavailable)? };
            let authorize = authorize_capability.then(|| crate::grants::BindingServiceAuthorization {
                credential: credential.to_owned(),
                host: action["host"].as_str().unwrap_or("").to_owned(),
                endpoints: action["endpoints"].as_object().cloned(),
            });
            let path = runtime.config.policy_file.clone().ok_or_else(|| invalid("policy unavailable"))?;
            drop(runtime);
            let mut activate = crate::native_policy_activation(state, path);
            let result = store.approve_pending_binding(binding, &contract, state, record,
                authorize, &mut activate);
            if record.status == "superseded" { return Ok(()); }
            result?;
            record.status = "approved".into(); changed = true;
            return Ok(());
        }
        if action["kind"] == "gateway_route" {
            let store = state.read().map_err(|_| invalid("runtime unavailable"))?.gateway_grants.clone()
                .ok_or_else(|| invalid("gateway grant store unavailable"))?;
            let scope = match record.option.as_deref() {
                Some("delegated_once") => crate::grants::GrantScope::Once,
                Some("run") => crate::grants::GrantScope::Remembered,
                _ => crate::grants::GrantScope::from_admin_lifetime(&json!(record.option))?,
            };
            let grant_expiry = match (scope, &requested_lifetime, resolved_work_binding, record.option.as_deref()) {
                (crate::grants::GrantScope::Once, RequestedLifetime::Until(_), _, _) => {
                    return Err(invalid(
                        "custom expiry is not supported with one-time route grants",
                    ));
                }
                (crate::grants::GrantScope::Once, RequestedLifetime::ForWork(_), _, _) => {
                    return Err(invalid(
                        "work-scoped lifetime is not supported with one-time route grants",
                    ));
                }
                (crate::grants::GrantScope::Remembered, RequestedLifetime::ForWork(_), Some(binding), _) => {
                    crate::grants::GrantExpiry::ForWork(binding)
                }
                (_, RequestedLifetime::ForWork(_), _, _) => {
                    return Err(invalid(
                        "work-scoped route grants require a remembered grant option",
                    ));
                }
                (_, RequestedLifetime::Until(until), _, _) => crate::grants::GrantExpiry::Until(*until),
                (crate::grants::GrantScope::Remembered, RequestedLifetime::Never, _, _) => {
                    crate::grants::GrantExpiry::Permanent
                }
                (crate::grants::GrantScope::Remembered, RequestedLifetime::Default, _, Some("remembered")) => {
                    crate::grants::GrantExpiry::Permanent
                }
                (_, RequestedLifetime::Never, _, _) => {
                    return Err(invalid("only remembered route grants can have no expiry"));
                }
                _ => crate::grants::GrantExpiry::DefaultTtl,
            };
            let request = crate::grants::GrantRequest { agent:action["agent"].as_str().unwrap_or("").into(),
                service:action["service"].as_str().unwrap_or("").into(),
                method:action["method"].as_str().unwrap_or("").into(), path:action["path"].as_str().unwrap_or("").into(), scope };
            let path = state.read().map_err(|_| invalid("runtime unavailable"))?.config.policy_file.clone()
                .ok_or_else(|| invalid("policy unavailable"))?;
            let mut activate = crate::native_policy_activation(state, path);
            let result = store.add_approval_grant_with_expiry(
                request,
                grant_expiry,
                time::OffsetDateTime::now_utc(),
                state,
                record,
                &mut activate,
            );
            if record.status == "superseded" { return Ok(()); }
            result?;
            record.status = "approved".into(); changed = true;
            return Ok(());
        }
        if !matches!(action["kind"].as_str(), Some("network_allow" | "credential_allow" | "service_authorize")) { return Err(invalid("approval action is not supported")); }
        let timed_expiry_str = match requested_lifetime {
            RequestedLifetime::Until(until) => Some(format_utc_expiry(until)?),
            RequestedLifetime::Default | RequestedLifetime::Never | RequestedLifetime::ForWork(_) => None,
        };
        record.result = if let Some(binding) = &resolved_work_binding {
            json!({"permission_changed":true,"lifetime":"work","work_binding":binding})
        } else if let Some(expires_str) = &timed_expiry_str {
            json!({"permission_changed":true,"lifetime":"timed","expires_at":expires_str})
        } else {
            json!({"permission_changed":true,"lifetime":"persistent"})
        };
        crate::edit_native_policy(state, true, |source| {
            if !check_saved(state, source, record)? {
                record.status = "superseded".into();
                record.result = Value::Null;
                return Ok(((), source.to_owned()));
            }
            let (mut document, context) = crate::policy::parse_toml_for_edit(source)
                .map_err(|_| invalid("policy unavailable"))?;
            if action["kind"] == "network_allow" {
                let scope = super::NetworkScope::new(action["host"].as_str().unwrap_or(""),
                    action["agent"].as_str(), action["port"].as_u64().and_then(|port| u16::try_from(port).ok()))?;
                if let Some(binding) = &resolved_work_binding {
                    let agent = action["agent"]
                        .as_str()
                        .filter(|agent| !agent.is_empty())
                        .ok_or_else(|| invalid("agent unavailable"))?;
                    let issued = issue_standing_work_access(&policy, record, binding.clone())?;
                    document["agents"][agent]["network_grants"][&record.approval_id] =
                        toml_edit::value(serde_json::to_string(&issued).map_err(unavailable)?);
                    record.result["issued_access"] = json!(issued);
                    record.result["scope"] = json!(scope);
                } else {
                    let hosts = super::hosts_table(&mut document, &scope)?;
                    let entry = hosts.entry(&scope.destination()).or_insert(toml_edit::Item::Value(
                        toml_edit::Value::InlineTable(toml_edit::InlineTable::new())));
                    let fields = entry.as_table_like_mut().ok_or_else(|| invalid("host entry must be a table"))?;
                    fields.insert("egress", toml_edit::value("allow"));
                    if let Some(expires_str) = &timed_expiry_str {
                        fields.insert("expires", toml_edit::value(expires_str.as_str()));
                    } else {
                        fields.remove("expires");
                    }
                    fields.insert("approval_id", toml_edit::value(&record.approval_id));
                    record.result["scope"] = json!(scope);
                }
            } else if action["kind"] == "credential_allow" {
                let agent = action["agent"]
                    .as_str()
                    .filter(|agent| !agent.is_empty())
                    .ok_or_else(|| invalid("agent unavailable"))?;
                let host = action["host"].as_str().ok_or_else(|| invalid("credential destination unavailable"))?;
                let fingerprints: Vec<String> = serde_json::from_value(action["credentials"].clone()).map_err(unavailable)?;
                if let Some(binding) = &resolved_work_binding {
                    let issued = issue_standing_work_access(&policy, record, binding.clone())?;
                    document["agents"][agent]["credential_grants"][&record.approval_id] =
                        toml_edit::value(serde_json::to_string(&issued).map_err(unavailable)?);
                    record.result["agent"] = json!(agent);
                    record.result["issued_access"] = json!(issued);
                    record.result["fingerprints"] = json!(fingerprints);
                    record.result["host"] = json!(host);
                    record.result["permission_count"] = json!(fingerprints.len());
                } else if let Some(expires_str) = &timed_expiry_str {
                    let issued = issue_standing_timed_access(&policy, record, expires_str.clone())?;
                    document["agents"][agent]["credential_grants"][&record.approval_id] =
                        toml_edit::value(serde_json::to_string(&issued).map_err(unavailable)?);
                    record.result["agent"] = json!(agent);
                    record.result["issued_access"] = json!(issued);
                    record.result["fingerprints"] = json!(fingerprints);
                    record.result["host"] = json!(host);
                    record.result["permission_count"] = json!(fingerprints.len());
                } else {
                    let count = super::insert_credentials_for_agent(
                        &mut document,
                        host,
                        Some(agent),
                        &fingerprints,
                        Some(&record.approval_id),
                    )?;
                    record.result["agent"] = json!(agent);
                    record.result["fingerprints"] = json!(fingerprints);
                    record.result["host"] = json!(host);
                    record.result["permission_count"] = json!(count);
                }
            } else {
                let agent = action["agent"].as_str().ok_or_else(|| invalid("agent unavailable"))?;
                let service = action["service"].as_str().ok_or_else(|| invalid("service unavailable"))?;
                let capability = action["capability"].as_str().ok_or_else(|| invalid("capability unavailable"))?;
                let host = action["host"].as_str().ok_or_else(|| invalid("service host unavailable"))?;
                let credential = parameters["credential"].as_str().ok_or_else(|| invalid("credential option unavailable"))?;
                let existing_table = document
                    .get("agents")
                    .and_then(toml_edit::Item::as_table_like)
                    .and_then(|agents| agents.get(agent))
                    .and_then(toml_edit::Item::as_table_like)
                    .and_then(|agent_tbl| agent_tbl.get("services"))
                    .and_then(toml_edit::Item::as_table_like)
                    .and_then(|services| services.get(service))
                    .and_then(toml_edit::Item::as_table_like);
                let existing_token = existing_table
                    .and_then(|t| t.get("token"))
                    .and_then(toml_edit::Item::as_str)
                    .unwrap_or("");
                let existing_ephemeral = existing_table.is_some_and(|t| {
                    t.get("expires_at").is_some() || t.get("work_binding").is_some()
                });
                let preserve_existing = resolved_work_binding.is_none()
                    && timed_expiry_str.is_none()
                    && !existing_ephemeral
                    && !crate::services::existing_service_capabilities(&document, agent, service).is_empty()
                    && existing_token == credential;
                if preserve_existing {
                    let capabilities = crate::services::add_service_capability_to_document(
                        &mut document,
                        agent,
                        service,
                        capability,
                        credential,
                        "agent",
                        host,
                        action["endpoints"].as_object(),
                    )
                    .map_err(|error| invalid(error.to_string()))?;
                    if action["endpoints"].is_object() {
                        record.result["endpoints"] = action["endpoints"].clone();
                    }
                    if capabilities.len() > 1 {
                        record.result["capabilities"] = json!(capabilities);
                    }
                } else {
                    document["agents"][agent]["services"][service]["capability"] = toml_edit::value(capability);
                    if let Some(fields) = document["agents"][agent]["services"][service].as_table_like_mut() {
                        fields.remove("capabilities");
                    }
                    document["agents"][agent]["services"][service]["account"] = toml_edit::value("agent");
                    if !credential.is_empty() {
                        document["agents"][agent]["services"][service]["token"] = toml_edit::value(credential);
                    } else if let Some(fields) = document["agents"][agent]["services"][service].as_table_like_mut() { fields.remove("token"); }
                    if let Some(binding) = &resolved_work_binding {
                        document["agents"][agent]["services"][service]["work_binding"] =
                            toml_edit::Item::Value(work_binding_toml_value(binding));
                        if let Some(fields) = document["agents"][agent]["services"][service].as_table_like_mut() {
                            fields.remove("expires_at");
                        }
                    } else if let Some(expires_str) = &timed_expiry_str {
                        document["agents"][agent]["services"][service]["expires_at"] = toml_edit::value(expires_str.as_str());
                        if let Some(fields) = document["agents"][agent]["services"][service].as_table_like_mut() {
                            fields.remove("work_binding");
                        }
                    } else if let Some(fields) = document["agents"][agent]["services"][service].as_table_like_mut() {
                        fields.remove("expires_at");
                        fields.remove("work_binding");
                    }
                    if let Some(endpoints) = action["endpoints"].as_object() {
                        for endpoint in endpoints.values() {
                            let origin = endpoint["origin"].as_str().ok_or_else(|| invalid("service origin unavailable"))?;
                            crate::services::bind_service_origin(&mut document, origin, service)
                                .map_err(unavailable)?;
                        }
                        record.result["endpoints"] = action["endpoints"].clone();
                    } else {
                        document["hosts"][host]["service"] = toml_edit::value(service);
                    }
                }
                record.result["service"] = json!(service);
                record.result["capability"] = json!(capability);
            }
            save_receipt(&mut document, record)?;
            Ok(((), crate::policy::restore_large_toml_integers(&document.to_string(), &context)))
        }).map_err(|_| invalid("approval effect could not be confirmed; inspect canonical state before retrying"))?;
        if record.status == "pending" { record.status = "approved".into(); changed = true; }
        Ok(())
    })?.ok_or_else(|| invalid("approval unavailable"))?;
    let policy = active_policy(state)?;
    let mut view = current_view(writer, &policy, &selected, Some(state))?;
    if changed {
        let mut event = Event::new(
            "admin.approval_decided",
            crate::audit::Kind::Admin,
            crate::audit::Severity::High,
            format!("Approval {} {}", selected.approval_id, selected.status),
        );
        event.agent = selected.authority.action["agent"]
            .as_str()
            .map(str::to_owned);
        event.request_id = Some(selected.request_id.clone());
        event.details =
            json!({"approval_id":selected.approval_id,"authority_digest":selected.authority_digest,
            "status":selected.status,"option":selected.option,"result":selected.result,
            "decider":match reviewer { Some((caller,name))=>json!({"kind":"agent","initiator":caller,"delegation":name}),None=>json!({"kind":"operator"}) }})
            .into();
        if tokio::runtime::Handle::current()
            .block_on(writer.emit_confirmed(event))
            .is_err()
        {
            view["audit_status"] = json!("unavailable; the canonical decision is saved");
        }
    }
    let status = if view["status"] == "activation_unconfirmed" {
        503
    } else if matches!(selected.status.as_str(), "expired" | "superseded") {
        409
    } else {
        200
    };
    Ok(Some((status, view)))
}

// HTTP consumes these operations without exposing the other approval helpers.
pub use delegation::notify as notify_delegation;
pub use route_challenge::{
    assessment as assess_route, grant as route_grant, observe as observe_route,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_reads_on_an_upgraded_store_skip_terminal_history() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().join("approvals.sqlite3"));
        store.initialize().unwrap();
        let conn = store.connect().unwrap();
        conn.execute_batch(
            "DROP INDEX approvals_pending_status;
             WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<2000)
             INSERT INTO approvals SELECT printf('closed-%d',i),'d','rejected','{}' FROM n;
             INSERT INTO approvals VALUES ('z','d','pending','1'),('a','d','pending','2');",
        )
        .unwrap();
        drop(conn);

        store.initialize().unwrap();
        let conn = store.connect().unwrap();
        let mut query = conn.prepare(STORED_PENDING_ROWS).unwrap();
        let selected: Vec<String> = query
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(selected, ["1", "2"]);
        let steps = query.get_status(rusqlite::StatementStatus::VmStep);
        assert!(steps < 200, "pending read used {steps} SQLite VM steps");
    }

    #[test]
    fn credential_binding_preserves_records_without_subscription_metadata() {
        let guard = crate::credential_guard::CredentialGuard::new(b"legacy-binding-test");
        let credential = crate::credentials::Credential::new(
            "legacy",
            "bearer",
            crate::credentials::Secret::new("synthetic"),
        );
        assert_eq!(
            guard.approval_binding(&credential),
            "hmac256:57e9407cfc1f3222841e5477db83459e989d1e3d47737e37ada673f2615e52b5"
        );
    }

    #[test]
    fn subscription_credential_binding_distinguishes_values_and_absence() {
        use crate::credentials::{Credential, Secret, SubscriptionClient};

        let guard = crate::credential_guard::CredentialGuard::new(b"subscription-binding-test");
        let mut bindings = std::collections::BTreeSet::new();
        for client in [
            None,
            Some(SubscriptionClient::Codex),
            Some(SubscriptionClient::Claude),
        ] {
            for scope in [None, Some(""), Some("value")] {
                for account in [None, Some(""), Some("value")] {
                    let mut credential =
                        Credential::new("fixture", "oauth2", Secret::new("synthetic"));
                    credential.subscription_client = client;
                    credential.refresh_scope = scope.map(str::to_owned);
                    credential.chatgpt_account_id = account.map(str::to_owned);
                    assert!(bindings.insert(guard.approval_binding(&credential)));
                }
            }
        }
    }

    #[test]
    fn credential_expiry_keeps_subsecond_precision() {
        let now = crate::policy::parse_expiry("2026-10-20T05:00:00.500Z").unwrap();
        assert!(!expired_at(Some("2026-10-20T05:00:00.750Z"), now));
        assert!(expired_at(Some("2026-10-20T05:00:00.250Z"), now));
        assert!(expired_at(Some("invalid"), now));
        assert!(!expired_at(None, now));
        assert_eq!(
            normalized_expiry("2026-10-20T06:00:00.750+01:00"),
            normalized_expiry("2026-10-20T05:00:00.750Z")
        );
        let guard = crate::credential_guard::CredentialGuard::new(b"expiry-test");
        let mut credential = crate::credentials::Credential::new(
            "expiry-test",
            "bearer",
            crate::credentials::Secret::new("synthetic"),
        );
        let binding = guard.approval_binding(&credential);
        credential.expires_at = Some(String::new());
        assert_eq!(guard.approval_binding(&credential), binding);
    }
}
