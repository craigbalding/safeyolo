//! Service-risk grants and contract-binding persistence. One Store (or its clones)
//! owns the active gateway state. Once reservations are process-local and must be
//! shared by all requests; they are not additional durable approvals.
//!
//! Unlike the former Python gateway, pending once requests reserve their grant and
//! persisted-state reload removes externally revoked grants and bindings. Live
//! sessions survive reload. No transport, HTTP authentication, or secret access is
//! activated here; callers supply trusted agent identity and activation callbacks.
//!
//! Binding persistence keeps authored integers beyond TOML's native i64 syntax
//! lossless through the shared policy adapter. The on-disk representation stays
//! an integer literal, while edits use a private in-memory marker only while
//! toml_edit holds the document.

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use std::cell::RefCell;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, Mutex, Weak},
};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};
use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, TableLike, Value};

use crate::{
    approvals::{ApprovalError, ErrorKind, PolicyActivation, update_policy},
    contracts::{ContractBinding, ContractTemplate},
    policy::{
        LargeIntegerContext, large_integer_marker_value, parse_expiry,
        parse_toml_document_with_context,
    },
    services::resource_matches,
};

type Result<T> = std::result::Result<T, ApprovalError>;
fn invalid(message: impl Into<String>) -> ApprovalError {
    ApprovalError {
        kind: ErrorKind::Invalid,
        message: message.into(),
    }
}
fn timestamp(now: OffsetDateTime) -> Result<String> {
    now.format(&Rfc3339)
        .map_err(|error| invalid(error.to_string()))
}
fn identifier(prefix: &str) -> String {
    format!(
        "{prefix}_{}",
        &uuid::Uuid::new_v4().simple().to_string()[..24]
    )
}
fn nonempty(values: &[&str]) -> Result<()> {
    if values.contains(&"") {
        Err(invalid("agent, service and request scope must be nonempty"))
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantScope {
    Once,
    Session,
    Remembered,
}
impl GrantScope {
    /// The admin API treats integer lifetimes as a session alias, not a TTL.
    pub fn from_admin_lifetime(value: &Json) -> Result<Self> {
        if value.is_boolean()
            || value
                .as_number()
                .is_some_and(|number| !number.to_string().contains(['.', 'e', 'E']))
        {
            return Ok(Self::Session);
        }
        match value.as_str() {
            Some("once") => Ok(Self::Once),
            Some("session") => Ok(Self::Session),
            Some("remembered") => Ok(Self::Remembered),
            _ => Err(invalid("lifetime must be once, session, or remembered")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub grant_id: String,
    pub agent: String,
    pub service: String,
    pub method: String,
    pub path: String,
    /// Canonical approvals name an observed resource. Operator-authored grants
    /// retain their existing pattern matching when this field is absent.
    #[serde(default, skip_serializing_if = "is_false")]
    pub literal_path: bool,
    pub scope: GrantScope,
    pub created: String,
    pub expires: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_binding: Option<crate::coord_rooms::work::WorkBinding>,
}

#[derive(Debug, Clone)]
pub(crate) struct BindingServiceAuthorization {
    pub credential: String,
    pub host: String,
    pub endpoints: Option<serde_json::Map<String, serde_json::Value>>,
}
impl Grant {
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        if self.scope == GrantScope::Remembered && self.expires == "never" {
            return false;
        }
        parse_expiry(&self.expires).is_none_or(|expires| now >= expires)
    }
    pub fn work_binding_active(&self, policy: Option<&crate::policy::Policy>) -> bool {
        match &self.work_binding {
            None => true,
            Some(binding) => policy.is_some_and(|policy| binding.is_active(policy)),
        }
    }
    pub fn matches(&self, scope: RequestScope<'_>, now: OffsetDateTime) -> bool {
        !self.is_expired(now)
            && self.agent == scope.agent
            && self.service == scope.service
            && self.method.eq_ignore_ascii_case(scope.method)
            && if self.literal_path {
                scope.path == self.path
            } else {
                resource_matches(scope.path, &self.path)
            }
    }
}
fn is_false(value: &bool) -> bool {
    !value
}
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum GrantExpiry {
    #[default]
    DefaultTtl,
    Until(OffsetDateTime),
    Permanent,
    ForWork(crate::coord_rooms::work::WorkBinding),
}
#[derive(Debug, Clone, Copy)]
pub struct RequestScope<'a> {
    pub agent: &'a str,
    pub service: &'a str,
    pub method: &'a str,
    pub path: &'a str,
}
#[derive(Debug, Clone)]
pub struct GrantRequest {
    pub agent: String,
    pub service: String,
    pub method: String,
    pub path: String,
    pub scope: GrantScope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Persistence {
    Durable,
    SessionOnly,
    AgentNotConfigured,
}
#[derive(Debug, Clone, Serialize)]
pub struct GrantAddition {
    pub grant: Grant,
    pub persistence: Persistence,
}
#[derive(Debug, Clone, Serialize)]
pub struct StoredBinding {
    #[serde(flatten)]
    pub binding: ContractBinding,
    pub created: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct BindingAddition {
    pub binding: StoredBinding,
    pub persistence: Persistence,
}
#[derive(Debug, Clone, Serialize)]
pub struct ListedGrant {
    #[serde(flatten)]
    pub grant: Grant,
    pub expired: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseOutcome {
    Consumed,
    Retained,
    Stale,
}

#[derive(Debug, Clone, Default)]
struct Snapshot {
    grants: Vec<Grant>,
    bindings: Vec<StoredBinding>,
    ephemeral_grants: BTreeSet<String>,
    ephemeral_bindings: BTreeSet<String>,
    reservations: BTreeMap<String, String>,
    ttl_seconds: i64,
    load_problems: Vec<String>,
}
impl Snapshot {
    fn view(&self) -> PublishedGrants {
        PublishedGrants {
            grants: self
                .grants
                .iter()
                .filter(|grant| !self.ephemeral_grants.contains(&grant.grant_id))
                .cloned()
                .collect(),
        }
    }

    fn from_document(
        document: &DocumentMut,
        now: OffsetDateTime,
        previous: Option<&Self>,
        context: &LargeIntegerContext,
    ) -> Result<Self> {
        let json = parse_toml_document_with_context(&document.to_string(), context)
            .map_err(|error| invalid(error.to_string()))?;
        let mut candidate = Self {
            ttl_seconds: previous.map_or(3600, |old| old.ttl_seconds),
            ..Self::default()
        };
        if let Some(ttl) = json.pointer("/gateway/grant_ttl_seconds") {
            let number = match ttl {
                Json::Bool(value) => Some(if *value { 1. } else { 0. }),
                _ => ttl.as_f64(),
            };
            if let Some(ttl) = number.filter(|ttl| *ttl > 0.) {
                if !ttl.is_finite() || ttl >= i64::MAX as f64 {
                    return Err(invalid("grant TTL exceeds supported duration"));
                }
                candidate.ttl_seconds = ttl as i64;
            }
        }
        if let Some(agents) = json.get("agents") {
            for (agent, data) in agents
                .as_object()
                .ok_or_else(|| invalid("agents must be a table"))?
            {
                let data = data
                    .as_object()
                    .ok_or_else(|| invalid("agent must be a table"))?;
                for raw in records(data.get("grants"))? {
                    match load_grant(agent, raw, now) {
                        Ok(grant) if grant.scope != GrantScope::Session => {
                            replace_grant(&mut candidate.grants, grant)
                        }
                        Ok(_) => {}
                        Err(error) => candidate
                            .load_problems
                            .push(format!("grant for {agent}: {error}")),
                    }
                }
                for raw in records(data.get("contract_bindings"))? {
                    // Unlike the old accumulating loader, reject an invalid candidate
                    // atomically rather than publishing earlier records from it.
                    let binding = load_binding(agent, raw, now)?;
                    replace_binding(&mut candidate.bindings, binding);
                }
            }
        }
        if let Some(previous) = previous {
            for grant in &previous.grants {
                if previous.ephemeral_grants.contains(&grant.grant_id) && !grant.is_expired(now) {
                    replace_grant(&mut candidate.grants, grant.clone());
                    candidate.ephemeral_grants.insert(grant.grant_id.clone());
                }
            }
            for binding in &previous.bindings {
                if previous
                    .ephemeral_bindings
                    .contains(&binding.binding.binding_id)
                {
                    replace_binding(&mut candidate.bindings, binding.clone());
                    candidate
                        .ephemeral_bindings
                        .insert(binding.binding.binding_id.clone());
                }
            }
            for (grant_id, reservation) in &previous.reservations {
                if let (Some(old), Some(new)) = (
                    previous
                        .grants
                        .iter()
                        .find(|grant| &grant.grant_id == grant_id),
                    candidate
                        .grants
                        .iter()
                        .find(|grant| &grant.grant_id == grant_id),
                ) && old == new
                {
                    candidate
                        .reservations
                        .insert(grant_id.clone(), reservation.clone());
                }
            }
        }
        Ok(candidate)
    }
}
fn records(value: Option<&Json>) -> Result<&[Json]> {
    match value {
        None => Ok(&[]),
        Some(Json::Array(values)) => Ok(values),
        _ => Err(invalid("grants and contract_bindings must be arrays")),
    }
}
fn load_grant(agent: &str, raw: &Json, now: OffsetDateTime) -> Result<Grant> {
    let mut raw = raw
        .as_object()
        .ok_or_else(|| invalid("grant must be an object"))?
        .clone();
    raw.insert("agent".into(), agent.into());
    raw.entry("grant_id")
        .or_insert_with(|| identifier("grt").into());
    raw.entry("scope").or_insert("once".into());
    raw.entry("created").or_insert(timestamp(now)?.into());
    if raw.get("expires").is_none_or(|value| value == "") {
        let created = raw
            .get("created")
            .and_then(Json::as_str)
            .and_then(parse_expiry)
            .ok_or_else(|| invalid("invalid grant creation time"))?;
        let expiry = created
            .checked_add(Duration::hours(1))
            .ok_or_else(|| invalid("grant expiry overflow"))?;
        raw.insert("expires".into(), timestamp(expiry)?.into());
    }
    serde_json::from_value(Json::Object(raw)).map_err(|error| invalid(error.to_string()))
}
fn load_binding(agent: &str, raw: &Json, now: OffsetDateTime) -> Result<StoredBinding> {
    let mut raw = raw
        .as_object()
        .ok_or_else(|| invalid("binding must be an object"))?
        .clone();
    raw.insert("agent".into(), agent.into());
    raw.entry("binding_id")
        .or_insert_with(|| identifier("cbs").into());
    let created = raw
        .get("created")
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| invalid("binding created must be a string"))
        })
        .transpose()?
        .unwrap_or(timestamp(now)?);
    let binding: ContractBinding =
        serde_json::from_value(Json::Object(raw)).map_err(|error| invalid(error.to_string()))?;
    nonempty(&[&binding.agent, &binding.service, &binding.capability])?;
    Ok(StoredBinding { binding, created })
}

/// Persist the defaults accepted by the old loader once, before a record can
/// become a live grant. Regenerating IDs or creation times on each reload would
/// invalidate an in-flight reservation and prevent durable consumption/revocation.
fn normalize_legacy_records(
    document: &mut DocumentMut,
    now: OffsetDateTime,
    context: &mut LargeIntegerContext,
) -> Result<()> {
    let source = parse_toml_document_with_context(&document.to_string(), context)
        .map_err(|error| invalid(error.to_string()))?;
    let Some(agents) = source.get("agents") else {
        return Ok(());
    };
    for (agent, data) in agents
        .as_object()
        .ok_or_else(|| invalid("agents must be a table"))?
    {
        for (collection, fields) in [
            ("grants", &["grant_id", "scope", "created", "expires"][..]),
            ("contract_bindings", &["binding_id", "created"][..]),
        ] {
            for (index, raw) in records(data.get(collection))?.iter().enumerate() {
                let defaults = if collection == "grants" {
                    let Ok(grant) = load_grant(agent, raw, now) else {
                        // Invalid grants remain reported/skipped by the snapshot
                        // loader; normalization must not turn them into approvals.
                        continue;
                    };
                    grant_record(&grant)?
                } else {
                    binding_record(&load_binding(agent, raw, now)?)?
                };
                let item = agent_table(document, agent)?
                    .and_then(|agent| agent.get_mut(collection))
                    .ok_or_else(|| invalid("record disappeared during normalization"))?;
                let record: &mut dyn TableLike = match item {
                    Item::ArrayOfTables(records) => records
                        .get_mut(index)
                        .ok_or_else(|| invalid("grant record disappeared"))?,
                    Item::Value(Value::Array(records)) => records
                        .get_mut(index)
                        .and_then(Value::as_inline_table_mut)
                        .ok_or_else(|| invalid("grant record must be an inline table"))?,
                    _ => return Err(invalid("grant/binding records must be an array of tables")),
                };
                for field in fields {
                    if !record.contains_key(field)
                        || (*field == "expires"
                            && record.get(field).and_then(Item::as_str) == Some(""))
                    {
                        record.insert(
                            field,
                            Item::Value(json_to_toml(&defaults[*field], context)?),
                        );
                    }
                }
            }
        }
    }
    Ok(())
}
fn replace_grant(grants: &mut Vec<Grant>, grant: Grant) {
    if let Some(existing) = grants
        .iter_mut()
        .find(|existing| existing.grant_id == grant.grant_id)
    {
        *existing = grant;
    } else {
        grants.push(grant);
    }
}
fn binding_key(binding: &ContractBinding) -> (&str, &str, &str) {
    (&binding.agent, &binding.service, &binding.capability)
}
fn replace_binding(bindings: &mut Vec<StoredBinding>, binding: StoredBinding) {
    if let Some(existing) = bindings
        .iter_mut()
        .find(|existing| binding_key(&existing.binding) == binding_key(&binding.binding))
    {
        *existing = binding;
    } else {
        bindings.push(binding);
    }
}

/// Durable grant permissions from one published policy generation. Reservations
/// and process-local sessions remain live in Store.
#[derive(Clone)]
pub struct PublishedGrants {
    grants: Arc<[Grant]>,
}

/// Clones share state and once reservations. Open one authoritative Store per
/// running gateway. Independent processes coordinate durable edits through flock;
/// they must not both act as live gateway grant consumers for the same policy.
#[derive(Clone)]
pub struct Store {
    path: PathBuf,
    state: Arc<Mutex<Snapshot>>,
}
impl Store {
    /// Normalize accepted legacy metadata atomically under the policy lock before
    /// publishing a snapshot. The defaults do not change granted permissions.
    pub fn open(path: impl Into<PathBuf>, now: OffsetDateTime) -> Result<Self> {
        let path = path.into();
        let snapshot = update_policy(
            &path,
            true,
            |document, context| {
                normalize_legacy_records(document, now, context)?;
                Snapshot::from_document(document, now, None, context)
            },
            |_| Ok(()),
        )?;
        Ok(Self {
            path,
            state: Arc::new(Mutex::new(snapshot)),
        })
    }
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Snapshot>> {
        self.state
            .lock()
            .map_err(|_| invalid("grant state lock poisoned"))
    }
    pub fn policy_path(&self) -> &std::path::Path {
        &self.path
    }

    /// Publish a prepared configuration through the same grant lock as native
    /// policy edits. Failed preparation cannot replace live grant state.
    pub(crate) fn publish_policy<T>(
        &self,
        policy: &crate::policy::Policy,
        publish: impl FnOnce(Option<PublishedGrants>) -> std::result::Result<T, crate::Error>,
    ) -> std::result::Result<T, crate::Error> {
        let mut current = self.lock()?;
        let next = if let Some(source) = policy.native_source_text() {
            let (document, context) = crate::policy::parse_toml_for_edit(source)?;
            Some(Snapshot::from_document(
                &document,
                OffsetDateTime::now_utc(),
                Some(&current),
                &context,
            )?)
        } else {
            None
        };
        let result = publish(next.as_ref().map(Snapshot::view))?;
        if let Some(next) = next {
            *current = next;
        }
        Ok(result)
    }

    pub(crate) fn view(&self) -> Result<PublishedGrants> {
        Ok(self.lock()?.view())
    }

    pub fn published_and_session_grants(&self, view: &PublishedGrants) -> Result<Vec<Grant>> {
        let current = self.lock()?;
        Ok(view
            .grants
            .iter()
            .chain(
                current
                    .grants
                    .iter()
                    .filter(|grant| current.ephemeral_grants.contains(&grant.grant_id)),
            )
            .cloned()
            .collect())
    }

    pub fn load_problems(&self) -> Result<Vec<String>> {
        Ok(self.lock()?.load_problems.clone())
    }
    pub(crate) fn approval_ttl_seconds(&self) -> Result<i64> {
        Ok(self.lock()?.ttl_seconds)
    }
    pub fn list_grants_for_agent(
        &self,
        agent: &str,
        now: OffsetDateTime,
    ) -> Result<Vec<ListedGrant>> {
        Ok(self
            .lock()?
            .grants
            .iter()
            .filter(|grant| grant.agent == agent)
            .map(|grant| ListedGrant {
                grant: grant.clone(),
                expired: grant.is_expired(now),
            })
            .collect())
    }
    pub fn list_grants(&self, now: OffsetDateTime) -> Result<Vec<ListedGrant>> {
        Ok(self
            .lock()?
            .grants
            .iter()
            .map(|grant| ListedGrant {
                grant: grant.clone(),
                expired: grant.is_expired(now),
            })
            .collect())
    }

    pub fn expiring_access(
        &self,
        runtime: &crate::Runtime,
        policy: &crate::policy::Policy,
    ) -> Result<Vec<crate::expiring_access::ExpiringAccess>> {
        let now = OffsetDateTime::now_utc();
        let reserved = self
            .lock()?
            .reservations
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        self.current_grants_for_report(now).map(|listed| {
            listed
                .into_iter()
                .filter(|entry| !entry.expired && !reserved.contains(&entry.grant.grant_id))
                .filter_map(|entry| gateway_expiry_view(&entry.grant, runtime, policy, now))
                .collect()
        })
    }

    pub fn extend_expiring_access(
        &self,
        runtime: &crate::Runtime,
        policy: &crate::policy::Policy,
        request: &crate::expiring_access::Extend,
        activate: impl FnMut(
            &str,
            PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<(), String>,
    ) -> Result<crate::expiring_access::Extension> {
        use crate::expiring_access::{Extension, deadline_after};
        let id = request
            .id
            .strip_prefix("gateway-grant:")
            .ok_or_else(|| invalid("Select a current gateway grant."))?;
        self.transaction(OffsetDateTime::now_utc(), true, |document, state, context| {
            if state.reservations.contains_key(id) { return Err(invalid("The grant is in use. Refresh expiring access.")); }
            let grant = state.grants.iter_mut().find(|grant| grant.grant_id == id)
                .ok_or_else(|| invalid("The gateway grant ended or was replaced. Refresh expiring access."))?;
            let now = OffsetDateTime::now_utc();
            let previous = gateway_expiry_view(grant, runtime, policy, now)
                .filter(|view| view.revision == request.revision)
                .ok_or_else(|| invalid("The gateway grant changed or is no longer active. Refresh expiring access."))?;
            let mut end = parse_expiry(&grant.expires).ok_or_else(|| invalid("Invalid gateway grant expiry."))?;
            if let Some(encoded) = &grant.delegated {
                let mut issued: crate::policy::delegation::IssuedAccess = serde_json::from_str(encoded)
                    .map_err(|_| invalid("Invalid gateway grant authority."))?;
                if let Some(bound) = issued.expires_at.as_deref().and_then(parse_expiry) {
                    end = end.min(bound);
                }
                if request.add_seconds == 0 || request.add_seconds > issued.max_extension(policy, end, now) {
                    return Err(invalid("The extension exceeds the current delegation bounds. Refresh expiring access."));
                }
                end = deadline_after(end, request.add_seconds)?;
                issued.extend_expiry(end).map_err(|error| invalid(error.to_string()))?;
                grant.delegated = Some(serde_json::to_string(&issued).map_err(|_| invalid("Cannot encode gateway grant authority."))?);
            } else {
                end = deadline_after(end, request.add_seconds)?;
            }
            grant.expires = timestamp(end)?;
            if !state.ephemeral_grants.contains(id) && !upsert_record(document, &grant.agent, "grants", "grant_id", id, grant_record(grant)?, None, context)? {
                return Err(invalid("The gateway grant is no longer configured."));
            }
            let current = gateway_expiry_view(grant, runtime, policy, now)
                .ok_or_else(|| invalid("The extended gateway grant is unavailable."))?;
            Ok(Extension { previous, current })
        }, activate)
    }

    /// Reporting reads current persisted permissions with this owner's live
    /// sessions. It never saves, activates or reserves a permission.
    pub(crate) fn current_grants_for_report(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<ListedGrant>> {
        use std::io::Read;
        let mut source = String::new();
        std::fs::File::open(&self.path)?
            .take(4 * 1024 * 1024 + 1)
            .read_to_string(&mut source)?;
        if source.len() > 4 * 1024 * 1024 {
            return Err(invalid("gateway metadata read budget reached"));
        }
        let (document, context) = crate::policy::parse_toml_for_edit(&source)
            .map_err(|error| invalid(error.to_string()))?;
        let previous = self.lock()?;
        let snapshot = Snapshot::from_document(&document, now, Some(&previous), &context)?;
        Ok(snapshot
            .grants
            .into_iter()
            .take(crate::peer_support::authority::MAX_FACTS + 1)
            .map(|grant| ListedGrant {
                expired: grant.is_expired(now),
                grant,
            })
            .collect())
    }
    pub fn binding_for_agent(
        &self,
        agent: &str,
        service: &str,
        capability: &str,
    ) -> Result<Option<StoredBinding>> {
        Ok(self
            .lock()?
            .bindings
            .iter()
            .find(|record| binding_key(&record.binding) == (agent, service, capability))
            .cloned())
    }
    /// Activation callbacks must not re-enter this Store. Both memory publication
    /// and the shared policy transaction remain serialized until activation ends.
    fn transaction<T>(
        &self,
        now: OffsetDateTime,
        skip_unchanged: bool,
        mutate: impl FnOnce(&mut DocumentMut, &mut Snapshot, &mut LargeIntegerContext) -> Result<T>,
        mut activate: impl FnMut(
            &str,
            PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<(), String>,
    ) -> Result<T> {
        let mut current = self.lock()?;
        let candidate_view = RefCell::new(None);
        let (result, next) = crate::approvals::policy_transaction(
            &self.path,
            skip_unchanged,
            |original| {
                let ((result, mut next), source) =
                    crate::approvals::prepare_policy_edit(original, |document, context| {
                        normalize_legacy_records(document, now, context)?;
                        let mut next =
                            Snapshot::from_document(document, now, Some(&current), context)?;
                        let result = mutate(document, &mut next, context)?;
                        Ok((result, next))
                    })?;
                if source == original {
                    // A no-op durable edit does not activate the saved document.
                    // Only process-local session changes may update live state.
                    let mut live = current.clone();
                    live.grants
                        .retain(|grant| !live.ephemeral_grants.contains(&grant.grant_id));
                    live.bindings.retain(|binding| {
                        !live
                            .ephemeral_bindings
                            .contains(&binding.binding.binding_id)
                    });
                    live.ephemeral_grants = next.ephemeral_grants;
                    live.ephemeral_bindings = next.ephemeral_bindings;
                    live.grants.extend(
                        next.grants
                            .into_iter()
                            .filter(|grant| live.ephemeral_grants.contains(&grant.grant_id)),
                    );
                    live.bindings
                        .extend(next.bindings.into_iter().filter(|binding| {
                            live.ephemeral_bindings
                                .contains(&binding.binding.binding_id)
                        }));
                    live.reservations
                        .retain(|id, _| live.grants.iter().any(|grant| &grant.grant_id == id));
                    next = live;
                }
                *candidate_view.borrow_mut() = Some(next.view());
                Ok(((result, next), source))
            },
            |source, activation| {
                let view = match activation {
                    PolicyActivation::Candidate => candidate_view.borrow().clone(),
                    PolicyActivation::Rollback { .. } => Some(current.view()),
                };
                activate(source, activation, view)
            },
        )?;
        *current = next;
        Ok(result)
    }
    /// Replace persisted records, removing revocations made outside this process.
    /// Same-process sessions survive; restart always discards them.
    pub fn reload(
        &self,
        now: OffsetDateTime,
        activate: impl FnMut(
            &str,
            PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<(), String>,
    ) -> Result<()> {
        let mut activate = activate;
        self.reload_native_policy(now, |source, activation, view| {
            activate(source, activation, view).map(|()| true)
        })
    }

    /// Whole native policy replacement retains this store's established lock
    /// order: store, policy file, then the runtime activation callback. The
    /// callback must not re-enter this store.
    pub(crate) fn edit_native_policy<T>(
        &self,
        skip_unchanged: bool,
        prepare: impl FnOnce(&str, &[Grant]) -> Result<(T, String)>,
        mut activate: impl FnMut(
            &str,
            crate::approvals::PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<(), String>,
    ) -> Result<T> {
        let mut current = self.lock()?;
        let next = RefCell::new(None);
        let result = crate::approvals::policy_transaction(
            &self.path,
            skip_unchanged,
            |original| {
                let (result, source) = prepare(original, &current.grants)?;
                if !skip_unchanged || source != original {
                    let (document, context) = crate::policy::parse_toml_for_edit(&source)
                        .map_err(|error| invalid(error.to_string()))?;
                    *next.borrow_mut() = Some(Snapshot::from_document(
                        &document,
                        OffsetDateTime::now_utc(),
                        Some(&current),
                        &context,
                    )?);
                }
                Ok((result, source))
            },
            |source, activation| {
                let view = match activation {
                    PolicyActivation::Candidate => next.borrow().as_ref().map(Snapshot::view),
                    PolicyActivation::Rollback { .. } => Some(current.view()),
                };
                activate(source, activation, view)
            },
        )?;
        if let Some(next) = next.into_inner() {
            *current = next;
        }
        Ok(result)
    }

    /// Reconcile a detected native policy change under the writer's file lock.
    /// Normalize accepted record metadata before admission. Unchanged bytes can
    /// activate without a rewrite; failed activation retains the prior snapshot.
    pub(crate) fn reload_native_policy(
        &self,
        now: OffsetDateTime,
        activate: impl FnMut(
            &str,
            PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<bool, String>,
    ) -> Result<()> {
        let mut current = self.lock()?;
        let next = RefCell::new(None);
        let activate = RefCell::new(activate);
        let activated = std::cell::Cell::new(false);
        crate::approvals::policy_transaction(
            &self.path,
            true,
            |original| {
                let (candidate, source) =
                    crate::approvals::prepare_policy_edit(original, |document, context| {
                        normalize_legacy_records(document, now, context)?;
                        Snapshot::from_document(document, now, Some(&current), context)
                    })?;
                // Explicit reload activates unchanged bytes without rewriting them.
                // New default metadata still uses the durable rollback transaction.
                if source == original {
                    activated.set(
                        activate.borrow_mut()(
                            &source,
                            PolicyActivation::Candidate,
                            Some(candidate.view()),
                        )
                        .map_err(|message| ApprovalError {
                            kind: ErrorKind::Activation,
                            message,
                        })?,
                    );
                }
                *next.borrow_mut() = Some(candidate);
                Ok(((), source))
            },
            |source, activation| {
                let view = match activation {
                    PolicyActivation::Candidate => next.borrow().as_ref().map(Snapshot::view),
                    PolicyActivation::Rollback { .. } => Some(current.view()),
                };
                let candidate_activation = matches!(activation, PolicyActivation::Candidate);
                let changed = activate.borrow_mut()(source, activation, view)?;
                if candidate_activation {
                    activated.set(changed);
                }
                Ok(())
            },
        )?;
        if activated.get() {
            *current = next
                .into_inner()
                .ok_or_else(|| invalid("grant candidate unavailable"))?;
        }
        Ok(())
    }
    pub fn add_grant(
        &self,
        request: GrantRequest,
        now: OffsetDateTime,
        activate: impl FnMut(
            &str,
            PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<(), String>,
    ) -> Result<GrantAddition> {
        self.add_grant_record(request, GrantExpiry::DefaultTtl, now, None, activate)
    }

    pub fn add_grant_with_expiry(
        &self,
        request: GrantRequest,
        expiry: GrantExpiry,
        now: OffsetDateTime,
        activate: impl FnMut(
            &str,
            PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<(), String>,
    ) -> Result<GrantAddition> {
        self.add_grant_record(request, expiry, now, None, activate)
    }

    pub(crate) fn add_approval_grant_with_expiry(
        &self,
        request: GrantRequest,
        expiry: GrantExpiry,
        now: OffsetDateTime,
        state: &crate::RuntimeState,
        record: &mut crate::approvals::pending::Record,
        activate: impl FnMut(
            &str,
            PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<(), String>,
    ) -> Result<GrantAddition> {
        self.add_grant_record(request, expiry, now, Some((state, record)), activate)
    }

    fn add_grant_record(
        &self,
        request: GrantRequest,
        expiry: GrantExpiry,
        now: OffsetDateTime,
        approval: Option<(&crate::RuntimeState, &mut crate::approvals::pending::Record)>,
        activate: impl FnMut(
            &str,
            PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<(), String>,
    ) -> Result<GrantAddition> {
        nonempty(&[
            &request.agent,
            &request.service,
            &request.method,
            &request.path,
        ])?;
        let ttl_seconds = self.approval_ttl_seconds()?;
        self.transaction(
            now,
            true,
            |document, state, context| {
                let mut approval = approval;
                if let Some((runtime, record)) = &mut approval
                    && !crate::approvals::pending::check_saved_grants(
                        runtime,
                        &document.to_string(),
                        record,
                        &state.grants,
                    )?
                {
                    record.status = "superseded".into();
                    return Err(invalid("approval is superseded; make a new request"));
                }
                let delegated = approval
                    .as_ref()
                    .and_then(|(_, record)| record.result.get("issued_access"))
                    .map(serde_json::to_string)
                    .transpose()
                    .map_err(|e| invalid(e.to_string()))?;
                let delegated_expiry = delegated
                    .as_deref()
                    .and_then(|s| {
                        serde_json::from_str::<crate::policy::delegation::IssuedAccess>(s).ok()
                    })
                    .and_then(|issued| issued.expires_at.as_deref().and_then(parse_expiry));
                let (expires, work_binding) = match (request.scope, expiry, delegated_expiry) {
                    (GrantScope::Remembered, GrantExpiry::Permanent, None) => {
                        ("never".to_owned(), None)
                    }
                    (GrantScope::Remembered, GrantExpiry::ForWork(binding), None) => {
                        binding.validate().map_err(invalid)?;
                        ("never".to_owned(), Some(binding))
                    }
                    (GrantScope::Remembered, GrantExpiry::ForWork(binding), Some(bound)) => {
                        binding.validate().map_err(invalid)?;
                        (timestamp(bound)?, Some(binding))
                    }
                    (_, GrantExpiry::ForWork(_), _) => {
                        return Err(invalid(
                            "work-scoped route grants require a remembered grant scope",
                        ));
                    }
                    (_, GrantExpiry::Permanent, Some(bound)) => (timestamp(bound)?, None),
                    (_, GrantExpiry::Until(until), bound) => {
                        if until <= now {
                            return Err(invalid("grant expiry must be in the future"));
                        }
                        (timestamp(bound.map_or(until, |b| b.min(until)))?, None)
                    }
                    (_, GrantExpiry::DefaultTtl, bound) => {
                        let default_end = now
                            .checked_add(Duration::seconds(ttl_seconds))
                            .ok_or_else(|| invalid("grant expiry overflow"))?;
                        (
                            timestamp(bound.map_or(default_end, |b| b.min(default_end)))?,
                            None,
                        )
                    }
                    (_, GrantExpiry::Permanent, None) => {
                        return Err(invalid("only remembered grants can have no expiry"));
                    }
                };
                let grant = Grant {
                    delegated,
                    work_binding,
                    grant_id: identifier("grt"),
                    agent: request.agent,
                    service: request.service,
                    method: request.method,
                    path: request.path,
                    literal_path: approval.is_some(),
                    scope: request.scope,
                    created: timestamp(now)?,
                    expires,
                };
                let persistence = if grant.scope == GrantScope::Session {
                    Persistence::SessionOnly
                } else if upsert_record(
                    document,
                    &grant.agent,
                    "grants",
                    "grant_id",
                    &grant.grant_id,
                    grant_record(&grant)?,
                    None,
                    context,
                )? {
                    Persistence::Durable
                } else {
                    Persistence::AgentNotConfigured
                };
                if persistence != Persistence::Durable {
                    state.ephemeral_grants.insert(grant.grant_id.clone());
                }
                replace_grant(&mut state.grants, grant.clone());
                if let Some((_, record)) = approval {
                    record.result["grant_id"] = serde_json::json!(grant.grant_id);
                    record.result["scope"] = serde_json::json!(grant.scope);
                    record.result["literal_path"] = serde_json::json!(grant.literal_path);
                    record.result["created"] = serde_json::json!(grant.created);
                    record.result["expires"] = serde_json::json!(grant.expires);
                    record.result["persistence"] = serde_json::json!(persistence);
                    if let Some(binding) = &grant.work_binding {
                        record.result["lifetime"] = serde_json::json!("work");
                        record.result["work_binding"] = serde_json::json!(binding);
                    }
                    crate::approvals::pending::save_receipt(document, record)?;
                }
                Ok(GrantAddition { grant, persistence })
            },
            activate,
        )
    }
    pub fn approve_binding(
        &self,
        binding: ContractBinding,
        contract: &ContractTemplate,
        now: OffsetDateTime,
        activate: impl FnMut(
            &str,
            PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<(), String>,
    ) -> Result<BindingAddition> {
        self.approve_binding_record(binding, contract, now, None, None, activate)
    }

    pub(crate) fn approve_pending_binding(
        &self,
        binding: ContractBinding,
        contract: &ContractTemplate,
        state: &crate::RuntimeState,
        pending: &mut crate::approvals::pending::Record,
        authorize: Option<BindingServiceAuthorization>,
        activate: impl FnMut(
            &str,
            PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<(), String>,
    ) -> Result<BindingAddition> {
        self.approve_binding_record(
            binding,
            contract,
            OffsetDateTime::now_utc(),
            Some((state, pending)),
            authorize,
            activate,
        )
    }

    fn approve_binding_record(
        &self,
        mut binding: ContractBinding,
        contract: &ContractTemplate,
        now: OffsetDateTime,
        approval: Option<(&crate::RuntimeState, &mut crate::approvals::pending::Record)>,
        authorize: Option<BindingServiceAuthorization>,
        activate: impl FnMut(
            &str,
            PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<(), String>,
    ) -> Result<BindingAddition> {
        nonempty(&[&binding.agent, &binding.service, &binding.capability])?;
        if binding.bound_values.is_empty() {
            return Err(invalid("bindings must be a nonempty object"));
        }
        contract
            .validate_grant_operations(&binding.grantable_operations)
            .map_err(|error| invalid(error.to_string()))?;
        // The service compiler still owns template, declared-tier and value
        // resolution checks. Unsupported selected operations cannot be saved.
        binding.binding_id = identifier("cbs");
        let record = StoredBinding {
            binding,
            created: timestamp(now)?,
        };
        self.transaction(
            now,
            true,
            |document, state, context| {
                if let Some((runtime, pending)) = approval {
                    if !crate::approvals::pending::check_saved(runtime, &document.to_string(), pending)? {
                        pending.status = "superseded".into();
                        return Err(invalid("approval is superseded; make a new request"));
                    }
                    pending.result = serde_json::json!({"binding_id":record.binding.binding_id,
                        "agent":record.binding.agent,"service":record.binding.service,"capability":record.binding.capability});
                    if let Some(auth) = &authorize {
                        let capabilities = crate::services::add_service_capability_to_document(
                            document,
                            &record.binding.agent,
                            &record.binding.service,
                            &record.binding.capability,
                            &auth.credential,
                            "agent",
                            &auth.host,
                            auth.endpoints.as_ref(),
                        )
                        .map_err(|error| invalid(error.to_string()))?;
                        pending.result["authorized_capability"] =
                            serde_json::json!(record.binding.capability);
                        pending.result["capabilities"] = serde_json::json!(capabilities);
                    }
                    crate::approvals::pending::save_receipt(document, pending)?;
                }
                let binding = &record.binding;
                let persistence = if upsert_record(
                    document,
                    &binding.agent,
                    "contract_bindings",
                    "binding_id",
                    &binding.binding_id,
                    binding_record(&record)?,
                    Some((&binding.service, &binding.capability)),
                    context,
                )? {
                    Persistence::Durable
                } else {
                    Persistence::AgentNotConfigured
                };
                for old in &state.bindings {
                    if binding_key(&old.binding) == binding_key(binding) {
                        state.ephemeral_bindings.remove(&old.binding.binding_id);
                    }
                }
                if persistence != Persistence::Durable {
                    state.ephemeral_bindings.insert(binding.binding_id.clone());
                }
                replace_binding(&mut state.bindings, record.clone());
                Ok(BindingAddition {
                    binding: record,
                    persistence,
                })
            },
            activate,
        )
    }
    pub fn revoke_grant(
        &self,
        agent: &str,
        grant_id: &str,
        now: OffsetDateTime,
        activate: impl FnMut(
            &str,
            PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<(), String>,
    ) -> Result<bool> {
        self.transaction(
            now,
            true,
            |document, state, _| {
                let Some(index) = state
                    .grants
                    .iter()
                    .position(|grant| grant.agent == agent && grant.grant_id == grant_id)
                else {
                    return Ok(false);
                };
                remove_record(document, agent, "grants", "grant_id", grant_id)?;
                state.grants.remove(index);
                state.ephemeral_grants.remove(grant_id);
                state.reservations.remove(grant_id);
                Ok(true)
            },
            activate,
        )
    }
    pub fn revoke_grant_by_id(
        &self,
        grant_id: &str,
        now: OffsetDateTime,
        activate: impl FnMut(
            &str,
            PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<(), String>,
    ) -> Result<bool> {
        let agent = self
            .lock()?
            .grants
            .iter()
            .find(|grant| grant.grant_id == grant_id)
            .map(|grant| grant.agent.clone());
        match agent {
            Some(agent) => self.revoke_grant(&agent, grant_id, now, activate),
            None => Ok(false),
        }
    }
    pub fn revoke_binding(
        &self,
        agent: &str,
        binding_id: &str,
        now: OffsetDateTime,
        activate: impl FnMut(
            &str,
            PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<(), String>,
    ) -> Result<bool> {
        self.transaction(
            now,
            true,
            |document, state, _| {
                let Some(index) = state.bindings.iter().position(|record| {
                    record.binding.agent == agent && record.binding.binding_id == binding_id
                }) else {
                    return Ok(false);
                };
                remove_record(
                    document,
                    agent,
                    "contract_bindings",
                    "binding_id",
                    binding_id,
                )?;
                state.bindings.remove(index);
                state.ephemeral_bindings.remove(binding_id);
                Ok(true)
            },
            activate,
        )
    }
    /// Reserve a matching once grant before the caller bypasses risky-route policy.
    /// No matching grant means the caller must perform ordinary policy enforcement.
    pub fn check_grant(
        &self,
        scope: RequestScope<'_>,
        now: OffsetDateTime,
    ) -> Result<Option<GrantLease>> {
        self.check_grant_matching(None, scope, now, None, None, |_| true)
    }

    pub fn check_active_grant(
        &self,
        view: &PublishedGrants,
        scope: RequestScope<'_>,
        now: OffsetDateTime,
        policy: Option<&crate::policy::Policy>,
        authority: Option<(
            &crate::policy::Policy,
            &crate::host_runs::AgentRun,
            &str,
            Option<&str>,
        )>,
    ) -> Result<Option<GrantLease>> {
        let effective_policy = policy.or_else(|| authority.map(|(p, _, _, _)| p));
        self.check_grant_matching(Some(view), scope, now, effective_policy, authority, |_| {
            true
        })
    }

    pub(crate) fn check_grant_matching(
        &self,
        view: Option<&PublishedGrants>,
        scope: RequestScope<'_>,
        now: OffsetDateTime,
        policy: Option<&crate::policy::Policy>,
        authority: Option<(
            &crate::policy::Policy,
            &crate::host_runs::AgentRun,
            &str,
            Option<&str>,
        )>,
        matches_authority: impl Fn(&Grant) -> bool,
    ) -> Result<Option<GrantLease>> {
        let effective_policy = policy.or_else(|| authority.map(|(p, _, _, _)| p));
        let lease = |(grant, reservation)| GrantLease {
            grant,
            reservation,
            state: Arc::downgrade(&self.state),
            release_on_drop: true,
            consume_on_success: true,
        };
        let reserve = |state: &mut Snapshot| {
            let grant = view
                .map_or(state.grants.as_slice(), |view| view.grants.as_ref())
                .iter()
                .chain(state.grants.iter().filter(|grant| {
                    view.is_some() && state.ephemeral_grants.contains(&grant.grant_id)
                }))
                .find(|grant| {
                    grant.matches(scope, now)
                        && grant.work_binding_active(effective_policy)
                        && matches_authority(grant)
                        && match grant.delegated.as_deref() {
                            None => true,
                            Some(encoded) => {
                                authority.is_some_and(|(policy, run, capability, binding)| {
                                    let Ok(issued) = serde_json::from_str::<
                                        crate::policy::delegation::IssuedAccess,
                                    >(encoded) else {
                                        return false;
                                    };
                                    issued.beneficiary == *run
                                        && issued.active(policy)
                                        && issued.action["capability"] == capability
                                        && issued.action["binding_id"].as_str() == binding
                                })
                            }
                        }
                        && !state.reservations.contains_key(&grant.grant_id)
                        // Once consumption and replacement remain live even for
                        // a request that acquired an earlier policy generation.
                        && (grant.scope != GrantScope::Once
                            || state.grants.iter().any(|current| current == *grant))
                })
                .cloned()?;
            let reservation = identifier("use");
            if grant.scope == GrantScope::Once {
                state
                    .reservations
                    .insert(grant.grant_id.clone(), reservation.clone());
            }
            Some((grant, reservation))
        };
        Ok(reserve(&mut *self.lock()?).map(lease))
    }

    pub fn finish_response(
        &self,
        mut lease: GrantLease,
        status: Option<u16>,
        now: OffsetDateTime,
        activate: impl FnMut(
            &str,
            PolicyActivation,
            Option<PublishedGrants>,
        ) -> std::result::Result<(), String>,
    ) -> Result<ResponseOutcome> {
        let consume = lease.consume_on_success
            && lease.grant.scope == GrantScope::Once
            && status.is_some_and(|status| status == 101 || (200..300).contains(&status));
        // A successful origin action must never regain its once grant because
        // persistence or activation failed. Keep that reservation fail-closed.
        // This quarantine is process-local: a failed durable write plus restart
        // cannot provide exactly-once external side effects across that crash.
        lease.release_on_drop = !consume;
        if !Weak::ptr_eq(&lease.state, &Arc::downgrade(&self.state)) {
            return Err(invalid("grant lease belongs to another store"));
        }
        if !consume {
            return Ok(ResponseOutcome::Retained);
        }
        self.transaction(
            now,
            true,
            |document, state, _| {
                if state.reservations.get(&lease.grant.grant_id) != Some(&lease.reservation) {
                    return Ok(ResponseOutcome::Stale);
                }
                remove_record(
                    document,
                    &lease.grant.agent,
                    "grants",
                    "grant_id",
                    &lease.grant.grant_id,
                )?;
                state
                    .grants
                    .retain(|grant| grant.grant_id != lease.grant.grant_id);
                state.ephemeral_grants.remove(&lease.grant.grant_id);
                state.reservations.remove(&lease.grant.grant_id);
                Ok(ResponseOutcome::Consumed)
            },
            activate,
        )
    }
}

/// Opaque, non-cloneable request reservation. Dropping after cancellation releases
/// this reservation only; an old request cannot release a replacement reservation.
pub struct GrantLease {
    grant: Grant,
    reservation: String,
    state: Weak<Mutex<Snapshot>>,
    release_on_drop: bool,
    consume_on_success: bool,
}
impl GrantLease {
    /// Ref discovery authorizes a Git operation but does not execute its pack.
    /// Retain the reservation until discovery ends, then release it for the POST.
    pub fn retain_for_git_discovery(&mut self) {
        self.consume_on_success = false;
    }
    pub fn grant(&self) -> &Grant {
        &self.grant
    }
}
impl Drop for GrantLease {
    fn drop(&mut self) {
        if self.release_on_drop
            && let Some(state) = self.state.upgrade()
            && let Ok(mut state) = state.lock()
            && state.reservations.get(&self.grant.grant_id) == Some(&self.reservation)
        {
            state.reservations.remove(&self.grant.grant_id);
        }
    }
}

fn gateway_expiry_view(
    grant: &Grant,
    runtime: &crate::Runtime,
    policy: &crate::policy::Policy,
    now: OffsetDateTime,
) -> Option<crate::expiring_access::ExpiringAccess> {
    if grant.is_expired(now) || !grant.work_binding_active(Some(policy)) {
        return None;
    }
    if let Some(binding) = &grant.work_binding
        && grant.expires == "never"
        && grant.delegated.is_none()
    {
        return Some(crate::expiring_access::ExpiringAccess {
            id: format!("gateway-grant:{}", grant.grant_id),
            revision: crate::expiring_access::expiry_revision(grant),
            kind: "gateway_grant".into(),
            agent: grant.agent.clone(),
            expires_at: None,
            end_condition: Some(format!(
                "Work {} completes or is cancelled",
                binding.short_label()
            )),
            guest_port: None,
            audience: None,
            max_add_seconds: 0,
            created_at: parse_expiry(&grant.created).map(|created| created.unix_timestamp()),
            scope: Some(format!("{} {} {}", grant.service, grant.method, grant.path)),
        });
    }
    if grant.scope == GrantScope::Remembered
        && grant.expires == "never"
        && grant.delegated.is_none()
    {
        return None;
    }
    let mut end = parse_expiry(&grant.expires)?;
    if let Some(encoded) = &grant.delegated {
        let issued: crate::policy::delegation::IssuedAccess = serde_json::from_str(encoded).ok()?;
        if !issued.active(policy)
            || !crate::approvals::pending::issued_credentials_current(runtime, &issued)
        {
            return None;
        }
        if let Some(bound) = issued.expires_at.as_deref().and_then(parse_expiry) {
            end = end.min(bound);
        }
    }
    Some(crate::expiring_access::ExpiringAccess {
        id: format!("gateway-grant:{}", grant.grant_id),
        revision: crate::expiring_access::expiry_revision(grant),
        kind: "gateway_grant".into(),
        agent: grant.agent.clone(),
        expires_at: Some(end.unix_timestamp()),
        end_condition: match grant.scope {
            GrantScope::Once => Some("One-time grant ends when consumed".into()),
            GrantScope::Session => Some("Proxy session ends".into()),
            GrantScope::Remembered => grant
                .work_binding
                .as_ref()
                .map(|binding| format!("Work {} completes or is cancelled", binding.short_label())),
        },
        guest_port: None,
        audience: None,
        max_add_seconds: if grant.work_binding.is_some() {
            0
        } else {
            grant
                .delegated
                .as_deref()
                .and_then(|encoded| {
                    serde_json::from_str::<crate::policy::delegation::IssuedAccess>(encoded).ok()
                })
                .map_or(u32::MAX, |issued| issued.max_extension(policy, end, now))
        },
        created_at: parse_expiry(&grant.created).map(|created| created.unix_timestamp()),
        scope: Some(format!("{} {} {}", grant.service, grant.method, grant.path)),
    })
}

fn grant_record(grant: &Grant) -> Result<Json> {
    let mut value = serde_json::to_value(grant).map_err(|error| invalid(error.to_string()))?;
    value.as_object_mut().unwrap().remove("agent");
    Ok(value)
}
fn binding_record(record: &StoredBinding) -> Result<Json> {
    let mut value = serde_json::to_value(record).map_err(|error| invalid(error.to_string()))?;
    value.as_object_mut().unwrap().remove("agent");
    Ok(value)
}
fn agent_table<'a>(
    document: &'a mut DocumentMut,
    agent: &str,
) -> Result<Option<&'a mut dyn TableLike>> {
    let Some(agents) = document.get_mut("agents") else {
        return Ok(None);
    };
    let agents = agents
        .as_table_like_mut()
        .ok_or_else(|| invalid("agents must be a table"))?;
    let Some(agent) = agents.get_mut(agent) else {
        return Ok(None);
    };
    agent
        .as_table_like_mut()
        .map(Some)
        .ok_or_else(|| invalid("agent must be a table"))
}
fn record_matches(
    item: &dyn TableLike,
    key: &str,
    value: &str,
    tuple: Option<(&str, &str)>,
) -> bool {
    if let Some((service, capability)) = tuple {
        item.get("service").and_then(Item::as_str) == Some(service)
            && item.get("capability").and_then(Item::as_str) == Some(capability)
    } else {
        item.get(key).and_then(Item::as_str) == Some(value)
    }
}
fn remove_from_list(
    item: &mut Item,
    key: &str,
    value: &str,
    tuple: Option<(&str, &str)>,
) -> Result<()> {
    if let Some(array) = item.as_array_of_tables_mut() {
        array.retain(|table| !record_matches(table, key, value, tuple));
        return Ok(());
    }
    if let Some(array) = item.as_array_mut() {
        array.retain(|record| {
            record
                .as_inline_table()
                .is_none_or(|table| !record_matches(table, key, value, tuple))
        });
        return Ok(());
    }
    Err(invalid("grant/binding records must be an array of tables"))
}
fn remove_record(
    document: &mut DocumentMut,
    agent: &str,
    collection: &str,
    key: &str,
    value: &str,
) -> Result<()> {
    if let Some(agent) = agent_table(document, agent)?
        && let Some(item) = agent.get_mut(collection)
    {
        remove_from_list(item, key, value, None)?;
    }
    Ok(())
}
// The agent, collection, key, value, and optional tuple are the explicit
// persisted-record identity shared with `record_matches`, `remove_from_list`,
// and `remove_record`.
#[allow(clippy::too_many_arguments)]
fn upsert_record(
    document: &mut DocumentMut,
    agent: &str,
    collection: &str,
    key: &str,
    value: &str,
    record: Json,
    tuple: Option<(&str, &str)>,
    context: &mut LargeIntegerContext,
) -> Result<bool> {
    let inline = document
        .get("agents")
        .and_then(Item::as_table_like)
        .and_then(|agents| agents.get(agent))
        .is_some_and(Item::is_inline_table);
    let Some(agent) = agent_table(document, agent)? else {
        return Ok(false);
    };
    if !agent.contains_key(collection) {
        agent.insert(
            collection,
            if inline {
                Item::Value(Value::Array(Array::new()))
            } else {
                Item::ArrayOfTables(ArrayOfTables::new())
            },
        );
    }
    let item = agent.get_mut(collection).unwrap();
    remove_from_list(item, key, value, tuple)?;
    let mut table = Table::new();
    for (key, value) in record
        .as_object()
        .ok_or_else(|| invalid("record must be an object"))?
    {
        table.insert(key, Item::Value(json_to_toml(value, context)?));
    }
    if let Some(array) = item.as_array_of_tables_mut() {
        array.push(table);
    } else if let Some(array) = item.as_array_mut() {
        array.push(Value::InlineTable(table.into_inline_table()));
    } else {
        return Err(invalid("records must be an array"));
    }
    Ok(true)
}

// serde_json's arbitrary_precision Number serializes through a private marker
// structure with non-JSON serializers. Convert values directly so even ordinary
// integers cannot become marker tables or rounded float bindings in policy TOML.
fn json_to_toml(value: &Json, context: &mut LargeIntegerContext) -> Result<Value> {
    Ok(match value {
        Json::Null => return Err(invalid("TOML cannot persist a null binding value")),
        Json::Bool(value) => Value::from(*value),
        Json::String(value) => Value::from(value.clone()),
        Json::Number(value) => {
            if let Some(integer) = value.as_i64() {
                Value::from(integer)
            } else if value.to_string().contains(['.', 'e', 'E']) {
                Value::from(
                    value
                        .as_f64()
                        .filter(|value| value.is_finite())
                        .ok_or_else(|| ApprovalError {
                            kind: ErrorKind::Unsupported,
                            message: "binding float exceeds finite TOML numeric range".into(),
                        })?,
                )
            } else {
                large_integer_marker_value(context, &value.to_string())
            }
        }
        Json::Array(values) => {
            let mut array = Array::new();
            for value in values {
                array.push(json_to_toml(value, context)?);
            }
            Value::Array(array)
        }
        Json::Object(values) => {
            let mut table = InlineTable::new();
            for (key, value) in values {
                table.insert(key, json_to_toml(value, context)?);
            }
            Value::InlineTable(table)
        }
    })
}
