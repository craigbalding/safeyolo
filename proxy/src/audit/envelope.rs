use indexmap::IndexMap;
use serde_json::Value;
use std::io::Write as _;
use time::OffsetDateTime;
use zeroize::{Zeroize, Zeroizing};

use super::{Error, ErrorKind, Result};
use safeyolo_python_json::circuit_value::CircuitValue;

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
    pub request_scope: Option<RequestScope>,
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
pub struct RequestScope {
    pub instance_id: String,
    pub runtime_id: String,
    pub client_connection_id: String,
    pub sandbox_run: Option<safeyolo_agent_run::AgentRun>,
}

impl Event {
    /// Preserve a producer's complete current envelope in a transactional outbox.
    pub fn encode_at(&self, at: OffsetDateTime) -> Result<String> {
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

    pub fn bind_request_scope(
        &mut self,
        instance: &str,
        runtime: &str,
        client: &str,
        sandbox_run: Option<&safeyolo_agent_run::AgentRun>,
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
    #[cfg(test)]
    pub(super) fn record(self, now: OffsetDateTime) -> Record {
        self.record_with_controls(now, false)
    }

    pub(super) fn record_with_controls(self, now: OffsetDateTime, named_controls: bool) -> Record {
        if let Some(result) = self.try_fast_record(now, named_controls) {
            return match result {
                Ok(line) => Record::Encoded(line),
                Err(_) => self.validation_error_record(now),
            };
        }
        match self.envelope(now) {
            Ok(value) => {
                let mut record = Record::Legacy(value);
                if named_controls {
                    record.name_control();
                }
                record
            }
            Err(_) => self.validation_error_record(now),
        }
    }

    fn validation_error_record(&self, now: OffsetDateTime) -> Record {
        let _ = writeln!(
            std::io::stderr().lock(),
            "[safeyolo] audit event validation failed"
        );
        let fallback = serde_json::json!({
            "schema_version": super::SCHEMA_VERSION,
            "ts": timestamp(now),
            "event": "ops.audit_validation_failed",
            "kind": "ops",
            "severity": self.severity.as_str(),
            "summary": "Audit event validation failed",
            "details": {
                "event": self.event,
                "kind": self.kind.as_str(),
                "summary": self.summary,
            },
        });
        Record::Encoded(Zeroizing::new(
            serde_json::to_string(&fallback).expect("fixed fallback JSON"),
        ))
    }

    /// Fast direct JSON serialization path when `details`, `approval.scope_hint`,
    /// and `attribution.provenance` are plain JSON objects (either `Value::Object`
    /// or `CircuitValue::Object`) without Python `CircuitValue::Temporal` or
    /// arbitrary-precision `BigInt` operands outside `i64`/`u64`.
    fn try_fast_record(
        &self,
        now: OffsetDateTime,
        named_controls: bool,
    ) -> Option<Result<Zeroizing<String>>> {
        if !is_fast_object(&self.details) {
            return None;
        }
        if let Some(approval) = &self.approval
            && !is_fast_object(&approval.scope_hint)
        {
            return None;
        }
        if let Some(attribution) = &self.attribution
            && let Some(provenance) = &attribution.provenance
            && !is_fast_object(provenance)
        {
            return None;
        }
        Some(self.encode_fast_json(now, named_controls))
    }

    fn encode_fast_json(
        &self,
        now: OffsetDateTime,
        named_controls: bool,
    ) -> Result<Zeroizing<String>> {
        let invalid = || Error(ErrorKind::Encoding);
        let kind_str = self.kind.as_str();
        if self.validation_failed
            || self.summary.is_empty()
            || !self.event.starts_with(kind_str)
            || !self.event[kind_str.len()..].starts_with('.')
            || self
                .event_id
                .as_ref()
                .is_some_and(|id| !(1..=128).contains(&id.chars().count()))
        {
            return Err(invalid());
        }

        // Fast-path NSM validation for traffic.flow directly over &Event before
        // serializing, avoiding any serde_json::Value round-trip.
        let fast_nsm_checked = if self.event == "traffic.flow" {
            match super::nsm::validate_traffic_flow_fast(self) {
                Some(Ok(())) => true,
                Some(Err(err)) => return Err(err),
                None => false,
            }
        } else {
            false
        };

        let mut buf = Zeroizing::new(Vec::<u8>::with_capacity(1024));
        buf.push(b'{');
        let mut first = true;
        write_kv_i64(
            &mut buf,
            &mut first,
            "schema_version",
            super::SCHEMA_VERSION,
        );
        if let Some(id) = self.event_id.as_deref() {
            write_kv_str(&mut buf, &mut first, "event_id", id);
        }
        write_key(&mut buf, &mut first, "ts");
        buf.push(b'"');
        write_timestamp_bytes(now, &mut buf);
        buf.push(b'"');
        write_kv_str(&mut buf, &mut first, "event", &self.event);
        write_kv_str(&mut buf, &mut first, "kind", kind_str);
        write_kv_str(&mut buf, &mut first, "severity", self.severity.as_str());
        write_kv_str(&mut buf, &mut first, "summary", &self.summary);
        if let Some(id) = self.request_id.as_deref() {
            write_kv_str(&mut buf, &mut first, "request_id", id);
        }
        if let Some(agent) = self.agent.as_deref() {
            write_kv_str(&mut buf, &mut first, "agent", agent);
        }
        if let Some(addon) = self.addon.as_deref() {
            if named_controls {
                write_kv_str(&mut buf, &mut first, "control", crate::control_label(addon));
            } else {
                write_kv_str(&mut buf, &mut first, "addon", addon);
            }
        }
        if let Some(decision) = self.decision {
            write_kv_str(&mut buf, &mut first, "decision", decision.as_str());
        }
        if let Some(host) = self.host.as_deref() {
            write_kv_str(&mut buf, &mut first, "host", host);
        }
        if let Some(approval) = &self.approval {
            write_key(&mut buf, &mut first, "approval");
            buf.push(b'{');
            let mut af = true;
            write_key(&mut buf, &mut af, "required");
            buf.extend_from_slice(if approval.required { b"true" } else { b"false" });
            write_kv_str(
                &mut buf,
                &mut af,
                "approval_type",
                approval.approval_type.as_str(),
            );
            write_kv_str(&mut buf, &mut af, "key", &approval.key);
            write_kv_str(&mut buf, &mut af, "target", &approval.target);
            write_key(&mut buf, &mut af, "scope_hint");
            write_fast_circuit_value(&approval.scope_hint, &mut buf)?;
            buf.push(b'}');
        }

        write_key(&mut buf, &mut first, "details");
        write_details_object(
            &self.details,
            self.attribution.as_ref(),
            self.request_scope.as_ref(),
            &mut buf,
        )?;
        buf.push(b'}');

        let line =
            Zeroizing::new(String::from_utf8(std::mem::take(&mut *buf)).map_err(|_| invalid())?);

        if !fast_nsm_checked
            && (self.kind == Kind::Network
                || super::nsm::is_event(&self.event)
                || super::nsm::is_request_decision(&self.event))
        {
            let value: Value = serde_json::from_str(&line).map_err(|_| invalid())?;
            if self.kind == Kind::Network
                || super::nsm::is_event(&self.event)
                || super::nsm::is_scoped(&value)
            {
                super::nsm::validate(&value)?;
            }
        }
        Ok(line)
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

fn temporal(value: &safeyolo_python_json::temporal::TemporalValue) -> Result<CircuitValue> {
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
    types: &safeyolo_python_json::temporal::TimestampPaths,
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

fn write_timestamp_bytes(now: OffsetDateTime, buf: &mut Vec<u8>) {
    let _ = write!(
        buf,
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    if now.microsecond() != 0 {
        let _ = write!(buf, ".{:06}", now.microsecond());
    }
    let offset = now.offset().whole_seconds();
    if offset == 0 {
        buf.push(b'Z');
    } else {
        let _ = write!(
            buf,
            "{}{:02}:{:02}",
            if offset < 0 { '-' } else { '+' },
            offset.abs() / 3600,
            offset.abs() / 60 % 60
        );
    }
}

fn is_fast_json_value(value: &Value, depth: usize) -> bool {
    if depth > 250 {
        return false;
    }
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => true,
        Value::Number(n) => n.is_i64() || n.is_u64() || n.is_f64(),
        Value::Array(items) => items.iter().all(|v| is_fast_json_value(v, depth + 1)),
        Value::Object(map) => map.values().all(|v| is_fast_json_value(v, depth + 1)),
    }
}

fn is_fast_circuit_value(value: &CircuitValue, depth: usize) -> bool {
    if depth > 250 {
        return false;
    }
    match value {
        CircuitValue::Bool(_) | CircuitValue::Float(_) => true,
        CircuitValue::Integer(n) => i64::try_from(n).is_ok() || u64::try_from(n).is_ok(),
        CircuitValue::Other(v) => is_fast_json_value(v, depth),
        CircuitValue::Array(items) => items.iter().all(|v| is_fast_circuit_value(v, depth + 1)),
        CircuitValue::Object(map) => map.values().all(|v| is_fast_circuit_value(v, depth + 1)),
        CircuitValue::Temporal(_) => false,
    }
}

fn is_fast_object(value: &CircuitValue) -> bool {
    match value {
        CircuitValue::Other(Value::Object(map)) => map.values().all(|v| is_fast_json_value(v, 1)),
        CircuitValue::Object(map) => map.values().all(|v| is_fast_circuit_value(v, 1)),
        _ => false,
    }
}

#[inline]
fn write_key(buf: &mut Vec<u8>, first: &mut bool, key: &str) {
    if !*first {
        buf.push(b',');
    }
    *first = false;
    let _ = serde_json::to_writer(&mut *buf, key);
    buf.push(b':');
}

#[inline]
fn write_kv_str(buf: &mut Vec<u8>, first: &mut bool, key: &str, value: &str) {
    write_key(buf, first, key);
    let _ = serde_json::to_writer(&mut *buf, value);
}

#[inline]
fn write_kv_i64(buf: &mut Vec<u8>, first: &mut bool, key: &str, value: i64) {
    write_key(buf, first, key);
    let _ = write!(buf, "{value}");
}

fn write_fast_json_value(value: &Value, buf: &mut Vec<u8>) -> Result<()> {
    match value {
        Value::Null => buf.extend_from_slice(b"null"),
        Value::Bool(true) => buf.extend_from_slice(b"true"),
        Value::Bool(false) => buf.extend_from_slice(b"false"),
        Value::Number(n) => {
            buf.extend_from_slice(n.as_str().as_bytes());
        }
        Value::String(s) => {
            serde_json::to_writer(&mut *buf, s).map_err(|_| Error(ErrorKind::Encoding))?;
        }
        Value::Array(items) => {
            buf.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    buf.push(b',');
                }
                write_fast_json_value(item, buf)?;
            }
            buf.push(b']');
        }
        Value::Object(map) => {
            buf.push(b'{');
            let mut first = true;
            for (k, v) in map {
                write_key(buf, &mut first, k);
                write_fast_json_value(v, buf)?;
            }
            buf.push(b'}');
        }
    }
    Ok(())
}

fn write_fast_circuit_value(value: &CircuitValue, buf: &mut Vec<u8>) -> Result<()> {
    match value {
        CircuitValue::Bool(true) => buf.extend_from_slice(b"true"),
        CircuitValue::Bool(false) => buf.extend_from_slice(b"false"),
        CircuitValue::Integer(n) => {
            if let Ok(i) = i64::try_from(n) {
                let _ = write!(buf, "{i}");
            } else if let Ok(u) = u64::try_from(n) {
                let _ = write!(buf, "{u}");
            } else {
                return Err(Error(ErrorKind::Encoding));
            }
        }
        CircuitValue::Float(f) => {
            if f.is_finite() {
                serde_json::to_writer(&mut *buf, f).map_err(|_| Error(ErrorKind::Encoding))?;
            } else {
                buf.extend_from_slice(b"null");
            }
        }
        CircuitValue::Other(v) => write_fast_json_value(v, buf)?,
        CircuitValue::Array(items) => {
            buf.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    buf.push(b',');
                }
                write_fast_circuit_value(item, buf)?;
            }
            buf.push(b']');
        }
        CircuitValue::Object(map) => {
            buf.push(b'{');
            let mut first = true;
            for (k, v) in map {
                write_key(buf, &mut first, k);
                write_fast_circuit_value(v, buf)?;
            }
            buf.push(b'}');
        }
        CircuitValue::Temporal(_) => return Err(Error(ErrorKind::Encoding)),
    }
    Ok(())
}

const TRUSTED_ATTRIBUTION_KEYS: &[&str] = &[
    "evidence_owner",
    "trusted_transport_identity",
    "initiator",
    "attribution_status",
    "attribution_provenance",
];

fn write_attribution_fields(
    attribution: &Attribution,
    buf: &mut Vec<u8>,
    first: &mut bool,
) -> Result<()> {
    if let Some(v) = attribution.evidence_owner.as_deref() {
        write_kv_str(buf, first, "evidence_owner", v);
    }
    if let Some(v) = attribution.trusted_transport_identity.as_deref() {
        write_kv_str(buf, first, "trusted_transport_identity", v);
    }
    if let Some(v) = attribution.initiator {
        write_kv_str(buf, first, "initiator", v.as_str());
    }
    if let Some(v) = attribution.status {
        write_kv_str(buf, first, "attribution_status", v.as_str());
    }
    if let Some(provenance) = &attribution.provenance {
        write_key(buf, first, "attribution_provenance");
        write_fast_circuit_value(provenance, buf)?;
    }
    Ok(())
}

fn attribution_has_fields(attribution: &Attribution) -> bool {
    attribution.evidence_owner.is_some()
        || attribution.trusted_transport_identity.is_some()
        || attribution.initiator.is_some()
        || attribution.status.is_some()
        || attribution.provenance.is_some()
}

fn write_details_object(
    details: &CircuitValue,
    attribution: Option<&Attribution>,
    scope: Option<&RequestScope>,
    buf: &mut Vec<u8>,
) -> Result<()> {
    buf.push(b'{');
    let mut first = true;
    let has_trusted_attr = attribution.is_some_and(attribution_has_fields);
    let skip_scope_key = |k: &str| {
        scope.is_some()
            && matches!(
                k,
                "instance_id" | "runtime_id" | "client_connection_id" | "sandbox_run"
            )
    };

    let mut prior_attr_written = false;

    match details {
        CircuitValue::Other(Value::Object(map)) => {
            for (k, v) in map {
                if skip_scope_key(k) {
                    continue;
                }
                if k == "attribution" {
                    if let Value::Object(nested) = v {
                        let has_other = nested
                            .keys()
                            .any(|nk| !TRUSTED_ATTRIBUTION_KEYS.contains(&nk.as_str()));
                        if has_other || has_trusted_attr {
                            write_key(buf, &mut first, "attribution");
                            buf.push(b'{');
                            let mut af = true;
                            for (nk, nv) in nested {
                                if !TRUSTED_ATTRIBUTION_KEYS.contains(&nk.as_str()) {
                                    write_key(buf, &mut af, nk);
                                    write_fast_json_value(nv, buf)?;
                                }
                            }
                            if let Some(attr) = attribution {
                                write_attribution_fields(attr, buf, &mut af)?;
                            }
                            buf.push(b'}');
                            prior_attr_written = true;
                        }
                    } else if !has_trusted_attr {
                        write_key(buf, &mut first, k);
                        write_fast_json_value(v, buf)?;
                        prior_attr_written = true;
                    }
                    continue;
                }
                write_key(buf, &mut first, k);
                write_fast_json_value(v, buf)?;
            }
        }
        CircuitValue::Object(map) => {
            for (k, v) in map {
                if skip_scope_key(k) {
                    continue;
                }
                if k == "attribution" {
                    match v {
                        CircuitValue::Object(nested) => {
                            let has_other = nested
                                .keys()
                                .any(|nk| !TRUSTED_ATTRIBUTION_KEYS.contains(&nk.as_str()));
                            if has_other || has_trusted_attr {
                                write_key(buf, &mut first, "attribution");
                                buf.push(b'{');
                                let mut af = true;
                                for (nk, nv) in nested {
                                    if !TRUSTED_ATTRIBUTION_KEYS.contains(&nk.as_str()) {
                                        write_key(buf, &mut af, nk);
                                        write_fast_circuit_value(nv, buf)?;
                                    }
                                }
                                if let Some(attr) = attribution {
                                    write_attribution_fields(attr, buf, &mut af)?;
                                }
                                buf.push(b'}');
                                prior_attr_written = true;
                            }
                        }
                        CircuitValue::Other(Value::Object(nested)) => {
                            let has_other = nested
                                .keys()
                                .any(|nk| !TRUSTED_ATTRIBUTION_KEYS.contains(&nk.as_str()));
                            if has_other || has_trusted_attr {
                                write_key(buf, &mut first, "attribution");
                                buf.push(b'{');
                                let mut af = true;
                                for (nk, nv) in nested {
                                    if !TRUSTED_ATTRIBUTION_KEYS.contains(&nk.as_str()) {
                                        write_key(buf, &mut af, nk);
                                        write_fast_json_value(nv, buf)?;
                                    }
                                }
                                if let Some(attr) = attribution {
                                    write_attribution_fields(attr, buf, &mut af)?;
                                }
                                buf.push(b'}');
                                prior_attr_written = true;
                            }
                        }
                        _ if !has_trusted_attr => {
                            write_key(buf, &mut first, k);
                            write_fast_circuit_value(v, buf)?;
                            prior_attr_written = true;
                        }
                        _ => {}
                    }
                    continue;
                }
                write_key(buf, &mut first, k);
                write_fast_circuit_value(v, buf)?;
            }
        }
        _ => return Err(Error(ErrorKind::Encoding)),
    }

    if has_trusted_attr
        && !prior_attr_written
        && let Some(attr) = attribution
    {
        write_key(buf, &mut first, "attribution");
        buf.push(b'{');
        let mut af = true;
        write_attribution_fields(attr, buf, &mut af)?;
        buf.push(b'}');
    }

    if let Some(scope) = scope {
        write_kv_str(buf, &mut first, "instance_id", &scope.instance_id);
        write_kv_str(buf, &mut first, "runtime_id", &scope.runtime_id);
        write_kv_str(
            buf,
            &mut first,
            "client_connection_id",
            &scope.client_connection_id,
        );
        if let Some(run) = &scope.sandbox_run {
            write_key(buf, &mut first, "sandbox_run");
            serde_json::to_writer(&mut *buf, run).map_err(|_| Error(ErrorKind::Encoding))?;
        }
    }

    buf.push(b'}');
    Ok(())
}

pub enum Record {
    Encoded(Zeroizing<String>),
    Legacy(CircuitValue),
}
impl Record {
    pub(super) fn owned_bytes(&self) -> u64 {
        match self {
            Self::Encoded(line) => line.len() as u64,
            Self::Legacy(root) => {
                use std::mem::size_of;
                let mut bytes = 0;
                let mut pending = vec![root];
                while let Some(value) = pending.pop() {
                    match value {
                        CircuitValue::Other(value) => bytes += crate::json_owned_bytes(value),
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
        }
    }
    pub(super) fn from_json(line: &str) -> Result<Self> {
        Ok(Self::Legacy(super::parse_record(line)?.into()))
    }
    pub(super) fn name_control(&mut self) {
        if let Self::Legacy(CircuitValue::Object(fields)) = self
            && let Some(value) = fields.shift_remove("addon")
        {
            let mut value = value;
            if let CircuitValue::Other(Value::String(name)) = &mut value {
                *name = crate::control_label(name).to_owned();
            }
            fields.insert("control".into(), value);
        }
    }
    pub(super) fn write_line(&self, out: &mut String) -> Result<()> {
        match self {
            Self::Encoded(line) => {
                out.push_str(line.as_str());
                out.push('\n');
                Ok(())
            }
            Self::Legacy(_) => {
                let encoded = self.encode()?;
                out.push_str(encoded.as_str());
                out.push('\n');
                Ok(())
            }
        }
    }
    pub(super) fn encode(&self) -> Result<Zeroizing<String>> {
        match self {
            Self::Encoded(line) => Ok(line.clone()),
            Self::Legacy(root) => {
                let mut pending = vec![root];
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
                root.render_json(false)
                    .map(Zeroizing::new)
                    .map_err(|_| Error(ErrorKind::Encoding))
            }
        }
    }
}
impl Drop for Record {
    fn drop(&mut self) {
        if let Self::Legacy(value) = self {
            wipe(value);
        }
    }
}
pub fn wipe(value: &mut CircuitValue) {
    fn drain(value: &mut CircuitValue, pending: &mut Vec<CircuitValue>) {
        match value {
            CircuitValue::Other(value) => crate::wipe_json(value),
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
#[path = "../../component-tests/audit/envelope.rs"]
mod tests;
