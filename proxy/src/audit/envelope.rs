use indexmap::IndexMap;
use serde_json::Value;
use std::io::Write as _;
use time::OffsetDateTime;
use zeroize::{Zeroize, Zeroizing};

use super::{Error, ErrorKind, Result};
use crate::circuits::CircuitValue;

macro_rules! names {
    ($name:ident { $($variant:ident => $value:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum $name { $($variant),+ }
        impl $name {
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $value),+ }
            }
        }
    }
}
names!(Kind { Security=>"security", Gateway=>"gateway", Traffic=>"traffic", Ops=>"ops", Admin=>"admin", Agent=>"agent", Coord=>"coord", Network=>"network" });
names!(Severity { Critical=>"critical", High=>"high", Medium=>"medium", Low=>"low" });
names!(Decision { Allow=>"allow", Deny=>"deny", Warn=>"warn", RequireApproval=>"require_approval", BudgetExceeded=>"budget_exceeded", Log=>"log" });
names!(ApprovalType { Credential=>"credential", NetworkEgress=>"network_egress", GatewayRoute=>"gateway_route", Service=>"service", ContractBinding=>"contract_binding", CoordRoom=>"coord_room", DesktopPresent=>"desktop_present", WebPublish=>"web_publish", Diagnostic=>"diagnostic", PolicySnapshot=>"policy_snapshot", PolicyChange=>"policy_change", SignalResponse=>"signal_response" });
names!(Initiator { Agent=>"agent", Operator=>"operator", External=>"external", Unknown=>"unknown" });
names!(AttributionStatus { Resolved=>"resolved", Delegated=>"delegated", Unavailable=>"unavailable", Conflict=>"conflict" });

/// These fields serialize inside details.attribution, not at the envelope root.
#[derive(Clone, Default)]
pub struct Attribution {
    pub evidence_owner: Option<String>,
    pub trusted_transport_identity: Option<String>,
    pub initiator: Option<Initiator>,
    pub status: Option<AttributionStatus>,
    pub provenance: Option<CircuitValue>,
}

pub struct Approval {
    pub required: bool,
    pub approval_type: ApprovalType,
    pub key: String,
    pub target: String,
    pub scope_hint: CircuitValue,
}

/// Owned audit input. No Debug/Serialize exposes fields to routine diagnostics.
/// Details retain the existing typed JSON number and temporal representation.
pub struct Event {
    validation_failed: bool,
    pub(crate) request_scope: Option<RequestScope>,
    pub event: String,
    pub kind: Kind,
    pub severity: Severity,
    pub summary: String,
    pub event_id: Option<String>,
    pub request_id: Option<String>,
    pub agent: Option<String>,
    pub addon: Option<String>,
    pub decision: Option<Decision>,
    pub host: Option<String>,
    pub approval: Option<Approval>,
    pub attribution: Option<Attribution>,
    pub details: CircuitValue,
}

/// Set only by the native connection owner at a request-path publication.
#[derive(Clone)]
pub(crate) struct RequestScope {
    pub(crate) instance_id: String,
    pub(crate) runtime_id: String,
    pub(crate) client_connection_id: String,
    pub(crate) sandbox_run: Option<crate::host_runs::AgentRun>,
}

impl Event {
    /// Preserve a producer's complete current envelope in a transactional outbox.
    pub(crate) fn encode_at(&self, at: OffsetDateTime) -> Result<String> {
        self.envelope(at)?
            .render_json(false)
            .map_err(|_| Error(ErrorKind::Encoding))
    }

    pub fn new(
        event: impl Into<String>,
        kind: Kind,
        severity: Severity,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            validation_failed: false,
            request_scope: None,
            event: event.into(),
            kind,
            severity,
            summary: summary.into(),
            event_id: None,
            request_id: None,
            agent: None,
            addon: None,
            decision: None,
            host: None,
            approval: None,
            attribution: None,
            details: CircuitValue::Object(IndexMap::new()),
        }
    }

    pub(crate) fn bind_request_scope(
        &mut self,
        instance: &str,
        runtime: &str,
        client: &str,
        sandbox_run: Option<&crate::host_runs::AgentRun>,
    ) {
        self.request_scope = Some(RequestScope {
            instance_id: instance.into(),
            runtime_id: runtime.into(),
            client_connection_id: client.into(),
            sandbox_run: sandbox_run.cloned(),
        });
        self.event_id
            .get_or_insert_with(|| uuid::Uuid::new_v4().to_string());
    }

    /// A concrete producer could not construct its event. Publish a current
    /// diagnostic without its payload, request scope or attribution.
    pub fn validation_fallback(
        event: impl Into<String>,
        kind: Kind,
        severity: Severity,
        summary: impl Into<String>,
    ) -> Self {
        let mut event = Self::new(event, kind, severity, summary);
        event.validation_failed = true;
        event
    }

    /// Invalid event fields produce a diagnostic through the same writer.
    pub(super) fn record(self, now: OffsetDateTime) -> Record {
        match self.envelope(now) {
            Ok(value) => Record(value),
            Err(_) => {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "[safeyolo] audit event validation failed"
                );
                Record(CircuitValue::Object(IndexMap::from([
                    (
                        "schema_version".into(),
                        CircuitValue::Integer(super::SCHEMA_VERSION.into()),
                    ),
                    ("ts".into(), text(timestamp(now))),
                    ("event".into(), text("ops.audit_validation_failed")),
                    ("kind".into(), text("ops")),
                    ("severity".into(), text(self.severity.as_str())),
                    ("summary".into(), text("Audit event validation failed")),
                    (
                        "details".into(),
                        CircuitValue::Object(IndexMap::from([
                            ("event".into(), text(self.event.clone())),
                            ("kind".into(), text(self.kind.as_str())),
                            ("summary".into(), text(self.summary.clone())),
                        ])),
                    ),
                ])))
            }
        }
    }

    fn envelope(&self, now: OffsetDateTime) -> Result<CircuitValue> {
        let invalid = || Error(ErrorKind::Encoding);
        if self.validation_failed
            || self.summary.is_empty()
            || !self.event.starts_with(&format!("{}.", self.kind.as_str()))
            || self
                .event_id
                .as_ref()
                .is_some_and(|id| !(1..=128).contains(&id.chars().count()))
        {
            return Err(invalid());
        }
        let mut fields = IndexMap::new();
        fields.insert(
            "schema_version".into(),
            CircuitValue::Integer(super::SCHEMA_VERSION.into()),
        );
        optional(&mut fields, "event_id", self.event_id.as_deref());
        fields.insert("ts".into(), text(timestamp(now)));
        fields.insert("event".into(), text(&self.event));
        fields.insert("kind".into(), text(self.kind.as_str()));
        fields.insert("severity".into(), text(self.severity.as_str()));
        fields.insert("summary".into(), text(&self.summary));
        optional(&mut fields, "request_id", self.request_id.as_deref());
        optional(&mut fields, "agent", self.agent.as_deref());
        optional(&mut fields, "addon", self.addon.as_deref());
        optional(&mut fields, "decision", self.decision.map(Decision::as_str));
        optional(&mut fields, "host", self.host.as_deref());
        if let Some(approval) = &self.approval {
            let scope = object(&approval.scope_hint)?;
            fields.insert(
                "approval".into(),
                CircuitValue::Object(IndexMap::from([
                    ("required".into(), CircuitValue::Bool(approval.required)),
                    (
                        "approval_type".into(),
                        text(approval.approval_type.as_str()),
                    ),
                    ("key".into(), text(&approval.key)),
                    ("target".into(), text(&approval.target)),
                    ("scope_hint".into(), CircuitValue::Object(scope)),
                ])),
            );
        }
        let mut details = if self.details.truthy() {
            object(&self.details)?
        } else {
            IndexMap::new()
        };
        // Only the producer's explicit attribution fields may supply ownership.
        // Remove claims from its payload before applying that trusted snapshot.
        if let Some(CircuitValue::Object(nested)) = details.get_mut("attribution") {
            for name in [
                "evidence_owner",
                "trusted_transport_identity",
                "initiator",
                "attribution_status",
                "attribution_provenance",
            ] {
                nested.shift_remove(name);
            }
            if nested.is_empty() {
                details.shift_remove("attribution");
            }
        }
        if let Some(attribution) = &self.attribution {
            let mut nested = IndexMap::new();
            optional(
                &mut nested,
                "evidence_owner",
                attribution.evidence_owner.as_deref(),
            );
            optional(
                &mut nested,
                "trusted_transport_identity",
                attribution.trusted_transport_identity.as_deref(),
            );
            optional(
                &mut nested,
                "initiator",
                attribution.initiator.map(Initiator::as_str),
            );
            optional(
                &mut nested,
                "attribution_status",
                attribution.status.map(AttributionStatus::as_str),
            );
            if let Some(provenance) = &attribution.provenance {
                nested.insert(
                    "attribution_provenance".into(),
                    CircuitValue::Object(object(provenance)?),
                );
            }
            if !nested.is_empty() {
                let mut prior = match details.get_mut("attribution") {
                    Some(CircuitValue::Object(value)) => std::mem::take(value),
                    _ => IndexMap::new(),
                };
                prior.extend(nested);
                details.insert("attribution".into(), CircuitValue::Object(prior));
            }
        }
        if let Some(scope) = &self.request_scope {
            details.insert("instance_id".into(), text(&scope.instance_id));
            details.insert("runtime_id".into(), text(&scope.runtime_id));
            details.insert(
                "client_connection_id".into(),
                text(&scope.client_connection_id),
            );
            details.shift_remove("sandbox_run");
            if let Some(run) = &scope.sandbox_run {
                details.insert("sandbox_run".into(), serde_json::json!(run).into());
            }
        }
        fields.insert("details".into(), CircuitValue::Object(details));
        let value = CircuitValue::Object(fields);
        if self.kind == Kind::Network
            || super::nsm::is_event(&self.event)
            || (super::nsm::is_request_decision(&self.event)
                && super::nsm::is_scoped(&value.json().map_err(|_| invalid())?))
        {
            super::nsm::validate(&value.json().map_err(|_| invalid())?)?;
        }
        Ok(value)
    }
}

fn object(value: &CircuitValue) -> Result<IndexMap<String, CircuitValue>> {
    object_at(value, 0)
}
fn object_at(value: &CircuitValue, depth: usize) -> Result<IndexMap<String, CircuitValue>> {
    match value {
        CircuitValue::Object(values) => values
            .iter()
            .map(|(key, value)| Ok((key.clone(), model_value(value, depth + 1)?)))
            .collect(),
        CircuitValue::Other(Value::Object(values)) => {
            object_at(&CircuitValue::from(Value::Object(values.clone())), depth)
        }
        CircuitValue::Temporal(_) => {
            let (raw, types) = value.annotated().ok_or(Error(ErrorKind::Encoding))?;
            let values = raw.as_object().ok_or(Error(ErrorKind::Encoding))?;
            if types.value_at(&[]).is_some()
                || values.keys().any(|key| types.key_at(&[key]).is_some())
            {
                return Err(Error(ErrorKind::Encoding));
            }
            let mut normalized = annotated(raw, types, &mut Vec::new(), depth)?;
            match &mut normalized {
                CircuitValue::Object(values) => Ok(std::mem::take(values)),
                _ => Err(Error(ErrorKind::Encoding)),
            }
        }
        _ => Err(Error(ErrorKind::Encoding)),
    }
}

fn model_value(value: &CircuitValue, depth: usize) -> Result<CircuitValue> {
    // No parser or model is recreated: normalize only JSON-mode Any values.
    // Pinned Pydantic serialization raises ValueError beyond this depth; this
    // is an envelope fallback, never policy rejection or a new traffic cap.
    if depth > 255 {
        return Err(Error(ErrorKind::Encoding));
    }
    match value {
        CircuitValue::Float(value) if !value.is_finite() => Ok(CircuitValue::Other(Value::Null)),
        CircuitValue::Array(values) => Ok(CircuitValue::Array(
            values
                .iter()
                .map(|value| model_value(value, depth + 1))
                .collect::<Result<_>>()?,
        )),
        CircuitValue::Object(_) => Ok(CircuitValue::Object(object_at(value, depth)?)),
        CircuitValue::Temporal(_) => {
            let (value, types) = value.annotated().ok_or(Error(ErrorKind::Encoding))?;
            annotated(value, types, &mut Vec::new(), depth)
        }
        CircuitValue::Other(Value::Array(_) | Value::Object(_) | Value::Number(_)) => {
            let normalized = value.json().map_err(|_| Error(ErrorKind::Encoding))?;
            model_value(&CircuitValue::from(normalized), depth)
        }
        _ => Ok(value.clone()),
    }
}

fn temporal(value: &crate::policy::TemporalValue) -> Result<CircuitValue> {
    let mut encoded = Zeroizing::new(Vec::new());
    value
        .write_model_json(&mut *encoded)
        .map_err(|_| Error(ErrorKind::Encoding))?;
    // Temporal model JSON is an ASCII quoted ISO value with no JSON escapes.
    Ok(text(
        std::str::from_utf8(&encoded[1..encoded.len() - 1])
            .map_err(|_| Error(ErrorKind::Encoding))?,
    ))
}
fn annotated(
    value: &Value,
    types: &crate::policy::TimestampPaths,
    path: &mut Vec<String>,
    depth: usize,
) -> Result<CircuitValue> {
    if depth > 255 {
        return Err(Error(ErrorKind::Encoding));
    }
    let parts: Vec<_> = path.iter().map(String::as_str).collect();
    if let Some(value) = types.value_at(&parts) {
        return temporal(value);
    }
    match value {
        Value::Object(values) => {
            let mut output = IndexMap::new();
            for (key, value) in values {
                path.push(key.clone());
                let parts: Vec<_> = path.iter().map(String::as_str).collect();
                let key = if let Some(value) = types.key_at(&parts) {
                    match temporal(value)? {
                        CircuitValue::Other(Value::String(ref text)) => text.clone(),
                        _ => unreachable!(),
                    }
                } else {
                    key.clone()
                };
                output.insert(key, annotated(value, types, path, depth + 1)?);
                path.pop();
            }
            Ok(CircuitValue::Object(output))
        }
        Value::Array(values) => {
            let mut output = Vec::new();
            for (index, value) in values.iter().enumerate() {
                path.push(index.to_string());
                output.push(annotated(value, types, path, depth + 1)?);
                path.pop();
            }
            Ok(CircuitValue::Array(output))
        }
        _ => model_value(&CircuitValue::from(value.clone()), depth),
    }
}

fn optional(fields: &mut IndexMap<String, CircuitValue>, name: &str, value: Option<&str>) {
    if let Some(value) = value {
        fields.insert(name.into(), text(value));
    }
}
fn text(value: impl Into<String>) -> CircuitValue {
    CircuitValue::Other(Value::String(value.into()))
}

fn timestamp(now: OffsetDateTime) -> String {
    let mut text = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    if now.microsecond() != 0 {
        text.push_str(&format!(".{:06}", now.microsecond()));
    }
    let offset = now.offset().whole_seconds();
    if offset == 0 {
        text.push('Z');
    } else {
        text.push_str(&format!(
            "{}{:02}:{:02}",
            if offset < 0 { '-' } else { '+' },
            offset.abs() / 3600,
            offset.abs() / 60 % 60
        ));
    }
    text
}

pub(super) struct Record(CircuitValue);
impl Record {
    pub(super) fn owned_bytes(&self) -> u64 {
        use std::mem::size_of;
        let mut bytes = 0;
        let mut pending = vec![&self.0];
        while let Some(value) = pending.pop() {
            match value {
                CircuitValue::Other(value) => {
                    bytes += crate::operator_stats::resources::json_owned_bytes(value)
                }
                CircuitValue::Integer(value) => bytes += (value.bits() / 8) as usize,
                CircuitValue::Array(values) => {
                    bytes += values.capacity() * size_of::<CircuitValue>();
                    pending.extend(values);
                }
                CircuitValue::Object(values) => {
                    bytes += values.capacity() * size_of::<(String, CircuitValue)>();
                    for (key, value) in values {
                        bytes += key.capacity();
                        pending.push(value);
                    }
                }
                _ => {}
            }
        }
        bytes as u64
    }
    pub(super) fn from_json(line: &str) -> Result<Self> {
        Ok(Self(super::parse_record(line)?.into()))
    }
    pub(super) fn name_control(&mut self) {
        if let CircuitValue::Object(fields) = &mut self.0
            && let Some(value) = fields.shift_remove("addon")
        {
            let mut value = value;
            if let CircuitValue::Other(Value::String(name)) = &mut value {
                *name = crate::policy::native::control_label(name).to_owned();
            }
            fields.insert("control".into(), value);
        }
    }
    pub(super) fn encode(&self) -> Result<Zeroizing<String>> {
        let mut pending = vec![&self.0];
        while let Some(value) = pending.pop() {
            match value {
                CircuitValue::Integer(value)
                    if value.to_string().trim_start_matches('-').len() > 4300 =>
                {
                    return Err(Error(ErrorKind::Encoding));
                }
                CircuitValue::Array(values) => pending.extend(values),
                CircuitValue::Object(values) => pending.extend(values.values()),
                _ => {}
            }
        }
        self.0
            .render_json(false)
            .map(Zeroizing::new)
            .map_err(|_| Error(ErrorKind::Encoding))
    }
}
impl Drop for Record {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}
pub(crate) fn wipe(value: &mut CircuitValue) {
    fn drain(value: &mut CircuitValue, pending: &mut Vec<CircuitValue>) {
        match value {
            CircuitValue::Other(value) => crate::credentials::wipe_json(value),
            CircuitValue::Array(values) => pending.append(values),
            CircuitValue::Object(values) => {
                // IndexMap keeps keys immutable while indexed: take entries first.
                for (mut key, value) in std::mem::take(values) {
                    key.zeroize();
                    pending.push(value);
                }
            }
            _ => {}
        }
    }
    let mut pending = Vec::new();
    drain(value, &mut pending);
    while let Some(mut value) = pending.pop() {
        drain(&mut value, &mut pending);
    }
}

#[cfg(test)]
mod tests;
