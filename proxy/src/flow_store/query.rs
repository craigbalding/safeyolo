//! Retained-flow selections and their query contract over the existing connection.
//!
//! Authorization belongs to the caller, which supplies `evidence_owner` from
//! trusted identity. The contract and validation use the same filter definitions.

use std::{cmp::Ordering, fmt};

use indexmap::IndexMap;
use num_bigint::BigInt;
use rusqlite::{Connection, params_from_iter, types::Value as SqlValue};
use serde_json::{Map, Value, json};
use zeroize::Zeroize;

use super::{Error, ErrorKind, FlowStore, SqlParams, row_map, sql_value};
use crate::{
    circuits::CircuitValue,
    policy::python_whitespace,
    python_text::{decimal, uppercase},
};

/// Validation text is available only for the caller's source-compatible 400.
/// Diagnostics never display filters, SQL parameters, or stored flow content.
pub enum QueryError {
    Validation(Box<ValidationError>),
    Store(Error),
}
impl QueryError {
    pub fn validation_details(&self) -> Option<Value> {
        match self {
            Self::Validation(error) => Some(json!({"code":error.code,"field":error.field,
                "value_type":error.value_type,"expected":error.expected,"alternatives":error.alternatives})),
            Self::Store(_) => None,
        }
    }
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Validation(_) => ErrorKind::Value,
            Self::Store(error) => error.kind(),
        }
    }
    pub fn validation_message(&self) -> Option<&str> {
        match self {
            Self::Validation(error) => Some(&error.message),
            Self::Store(_) => None,
        }
    }
}
impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("flow query failed")
    }
}
impl fmt::Debug for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.kind(), f)
    }
}
impl std::error::Error for QueryError {}
impl From<Error> for QueryError {
    fn from(error: Error) -> Self {
        Self::Store(error)
    }
}
impl From<rusqlite::Error> for QueryError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Store(error.into())
    }
}
type Result<T> = std::result::Result<T, QueryError>;

const CONTEXT_EXACT: &[&str] = &[
    "engagement_id",
    "agent_id",
    "evidence_owner",
    "trusted_transport_identity",
    "initiator",
    "attribution_status",
    "run",
    "test",
    "role",
    "test_agent",
    "suite",
    "subject",
    "step",
    "intent",
    "expect",
];
const FLOW_EXACT: &[&str] = &["host", "method", "status_code", "flow_state", "source_type"];
const SEARCH_ONLY_EXACT: &[&str] = &["request_id"];
const TEXT: &[&str] = &[
    "path_contains",
    "text_contains",
    "response_header_contains",
    "request_header_contains",
    "tag",
    "path",
    "q",
    "status_class",
];
const INTEGER: &[&str] = &[
    "status_code",
    "status_min",
    "status_max",
    "from_ts",
    "to_ts",
    "limit",
    "offset",
];
const DIMENSIONS: &[&str] = &[
    "agent_id",
    "evidence_owner",
    "trusted_transport_identity",
    "initiator",
    "attribution_status",
    "test",
    "intent",
    "expect",
];
const SUMMARY: &str = "id, request_id, ts_start, ts_end, duration_ms,
 engagement_id, agent_id, evidence_owner, trusted_transport_identity, initiator,
 attribution_status, attribution_provenance_json, source_id,
 run, test, role, test_agent, suite, subject, step, intent, expect,
 source_type, flow_state, method, host, path, query_string, full_url, status_code, reason, connection_json,
 request_content_type, response_content_type, is_websocket, request_body_size, response_body_size,
 request_body_truncated, response_body_truncated, response_body_text_preview";
const FTS_SUMMARY: &str = "f.id, f.request_id, f.ts_start, f.duration_ms,
 f.engagement_id, f.agent_id, f.evidence_owner, f.trusted_transport_identity, f.initiator,
 f.attribution_status, f.attribution_provenance_json, f.run, f.test, f.role, f.test_agent,
 f.suite, f.subject, f.step, f.intent, f.expect, f.method, f.host, f.path, f.status_code, f.flow_state, f.connection_json";

/// Values are deliberately absent: errors may be reported but must not echo searches.
pub struct ValidationError {
    message: String,
    code: &'static str,
    field: String,
    value_type: &'static str,
    expected: String,
    alternatives: Vec<String>,
}
fn value_type(value: Option<&CircuitValue>) -> &'static str {
    match value {
        None => "omitted",
        Some(CircuitValue::Integer(_)) => "integer",
        Some(CircuitValue::Float(_)) => "number",
        Some(CircuitValue::Bool(_)) => "boolean",
        Some(CircuitValue::Array(_)) => "array",
        Some(CircuitValue::Object(_)) => "object",
        Some(CircuitValue::Other(Value::String(_))) => "string",
        _ => "null",
    }
}
fn invalid(
    message: impl Into<String>,
    code: &'static str,
    field: &str,
    value: Option<&CircuitValue>,
    expected: impl Into<String>,
    alternatives: Vec<String>,
) -> QueryError {
    QueryError::Validation(Box::new(ValidationError {
        message: message.into(),
        code,
        field: field.into(),
        value_type: value_type(value),
        expected: expected.into(),
        alternatives,
    }))
}

/// Collection operations advertised by the Agent API. Validation and discovery
/// both use `filters`; no adapter owns a second accepted-filter inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryOperation {
    Search,
    Endpoints,
    Facets,
    ResponseBodies,
    RequestBodies,
}
impl QueryOperation {
    pub const ALL: [Self; 5] = [
        Self::Search,
        Self::Endpoints,
        Self::Facets,
        Self::ResponseBodies,
        Self::RequestBodies,
    ];
    pub fn path(self) -> &'static str {
        match self {
            Self::Search => "/api/flows/search",
            Self::Endpoints => "/api/flows/endpoints",
            Self::Facets => "/api/flows/facets",
            Self::ResponseBodies => "/api/flows/body-search",
            Self::RequestBodies => "/api/flows/request-body-search",
        }
    }
    pub fn required_filters(self) -> &'static [&'static str] {
        if self.body_search() {
            &["engagement_id", "query"]
        } else {
            &[]
        }
    }
    /// Preserve required-field errors before an unresolved caller's 403.
    /// This validates presence only and performs no store read.
    pub fn validate_required(self, input: &CircuitValue) -> Result<()> {
        let Some(filters) = input.as_object() else {
            return Ok(());
        };
        for &field in self.required_filters() {
            if !filters.get(field).is_some_and(CircuitValue::truthy) {
                return Err(invalid(
                    format!("{field} required"),
                    "required_filter",
                    field,
                    filters.get(field),
                    "non-empty string",
                    vec![],
                ));
            }
        }
        Ok(())
    }
    fn body_search(self) -> bool {
        matches!(self, Self::ResponseBodies | Self::RequestBodies)
    }
    fn default_limit(self) -> i64 {
        if self == Self::Endpoints { 100 } else { 50 }
    }
    fn order(self) -> &'static str {
        match self {
            Self::Endpoints => "count DESC, method ASC, host ASC, path ASC",
            Self::Facets => "count DESC, value ASC (per dimension)",
            _ => "ts_start DESC, id DESC",
        }
    }
    fn filters(self) -> Vec<&'static str> {
        let mut names = CONTEXT_EXACT.to_vec();
        names.extend(["from_ts", "to_ts"]);
        match self {
            Self::Search => {
                names.extend(FLOW_EXACT);
                names.extend(TEXT);
                names.extend(INTEGER);
                names.extend(SEARCH_ONLY_EXACT);
            }
            Self::Facets => names.extend(FLOW_EXACT),
            Self::Endpoints => names.extend(["limit", "offset"]),
            _ => names.extend(["query", "host", "path", "limit", "offset"]),
        }
        names.sort_unstable();
        names.dedup();
        names
    }
}
fn filter_contract(operation: QueryOperation, name: &str) -> Value {
    let matching = match name {
        "evidence_owner" => "Agent API replaces any supplied value with trusted caller identity",
        "from_ts" => "ts_start >= value; integer Unix milliseconds, UTC, inclusive",
        "to_ts" => "ts_start <= value; integer Unix milliseconds, UTC, inclusive",
        "limit" => "page size; minimum 1; values above 500 clamp to 500",
        "offset" => "zero-based number of matching rows to skip; minimum 0",
        "status_min" => "status_code >= value",
        "status_max" => "status_code <= value",
        "status_class" => "2xx, 3xx, 4xx or 5xx; ASCII case normalized to lowercase",
        "method" => "exact match after Unicode uppercase normalization",
        "path" if operation.body_search() => "exact path match",
        "path" | "path_contains" => {
            "SQLite LIKE (ASCII case-insensitive, non-ASCII case-sensitive) substring of path; % and _ are wildcards"
        }
        "text_contains" => {
            "SQLite LIKE (ASCII case-insensitive, non-ASCII case-sensitive) substring of retained request or response text preview; % and _ are wildcards"
        }
        "request_header_contains" => {
            "SQLite LIKE (ASCII case-insensitive, non-ASCII case-sensitive) substring of stored request headers JSON; % and _ are wildcards"
        }
        "response_header_contains" => {
            "SQLite LIKE (ASCII case-insensitive, non-ASCII case-sensitive) substring of stored response headers JSON; % and _ are wildcards"
        }
        "q" => {
            "SQLite LIKE (ASCII case-insensitive, non-ASCII case-sensitive) substring of path, host, full_url or retained body text previews; % and _ are wildcards"
        }
        "tag" => "exact tag name, or name:value (split at first colon)",
        "query" => {
            "FTS5 token search over retained indexed body text; whitespace-separated quoted terms, combined with AND"
        }
        _ => "exact match (SQLite BINARY string comparison)",
    };
    json!({"name":name,"value_type":if INTEGER.contains(&name) {"integer or integer string"} else {"non-empty string"},
    "matching":matching,"required":operation.required_filters().contains(&name),
    "example":match name {
        "limit" => json!(20), "offset" | "from_ts" => json!(0), "to_ts" => json!(2000),
        "status_code" | "status_min" | "status_max" => json!(200), "status_class" => json!("2xx"),
        "method" => json!("GET"), "host" => json!("example.invalid"),
        "request_id" => json!("req-synthetic-1693"), _ => json!("synthetic"),
    }})
}
/// Discovery performs no store reads and contains no principal-specific data.
pub fn query_contract() -> Value {
    json!({"schema_version":1,"operations":QueryOperation::ALL.map(|op| json!({
        "path":op.path(),"methods":if op==QueryOperation::Search {vec!["GET","POST","DELETE"]} else {vec!["POST"]},
        "filters":op.filters().into_iter().map(|name|filter_contract(op,name)).collect::<Vec<_>>(),
        "combination":"All filters are ANDed. from_ts <= to_ts and status_min <= status_max. No implicit filter aliases. Unknown filters are errors.",
        "integers":"JSON integers or signed decimal strings (Unicode decimal digits and single digit-separating underscores); booleans/fractions are invalid. Non-limit values must fit signed 64-bit SQLite integers.",
        "query_parameters":"GET search decodes percent escapes; first value wins for repeated keys. POST and DELETE search read JSON filters without mutations.",
        "order":op.order(),"time":{"unit":"Unix milliseconds","timezone":"UTC","field":"ts_start","from_boundary":"inclusive","to_boundary":"inclusive"},"pagination":if op==QueryOperation::Facets {json!({"kind":"none","limit":null})} else {json!({"kind":"offset","default_limit":op.default_limit(),"max_limit":500,"lookahead_rows":1,"stability":"Traverse an unchanged store; concurrent insertion/deletion can shift offsets."})},
        "result_field":match op {QueryOperation::Facets=>"facets",QueryOperation::Endpoints=>"endpoints",_=>"flows"},
        "returned_fields":match op {
            QueryOperation::Search => SUMMARY.split(',').map(str::trim).filter(|s|*s!="response_body_text_preview").chain(["response_preview"]).collect::<Vec<_>>(),
            QueryOperation::Endpoints => vec!["method","host","path","count","last_seen","status_codes"],
            QueryOperation::Facets => vec!["value","count","last_seen"],
            _ => FTS_SUMMARY.split(',').map(str::trim).map(|s|s.strip_prefix("f.").unwrap_or(s)).chain(["snippet"]).collect::<Vec<_>>(),
        },
        "example":if op.body_search() {json!({"engagement_id":"synthetic","query":"needle","limit":20})} else {json!({})}
    })),
    "count":"Top-level count is the number of returned rows on this page, not total matches. Endpoint/facet row count is the number of matching flows in that group; facets have no top-level count.",
    "fields":{"id":"SQLite retained flow ID, local to this store", "request_id":"canonical capture identifier from X-SafeYolo-Request-Id; distinct from id", "method":"HTTP request method", "path":"request path", "status_code":"HTTP response status; not flow_state or a wrapper status", "ts_start":"Unix milliseconds UTC"},
    "visibility":"Collection queries use trusted caller evidence_owner, including privileged by-request-id callers. User scope fields cannot expand access.",
    "metadata_privacy":"Text values are redacted except recognized HTTP methods and status_class. Supplied field names, numeric values and normalized/default pagination are reported. Keep original filters to follow next_offset.",
    "empty_results":"Zero matches does not establish that no traffic occurred or was captured. Hints use only this query and page; capture, retention and other principals are not inspected."})
}
fn failure(kind: ErrorKind) -> QueryError {
    Error(kind).into()
}

type Filters = IndexMap<String, CircuitValue>;

fn text(value: &CircuitValue) -> Option<&str> {
    match value {
        CircuitValue::Other(Value::String(value)) => Some(value),
        _ => None,
    }
}
fn text_value(value: impl Into<String>) -> CircuitValue {
    CircuitValue::Other(Value::String(value.into()))
}
fn is_null(value: &CircuitValue) -> bool {
    matches!(value, CircuitValue::Other(Value::Null))
}
fn wipe(value: &mut CircuitValue) {
    let mut pending = vec![std::mem::replace(value, CircuitValue::Other(Value::Null))];
    while let Some(mut value) = pending.pop() {
        match &mut value {
            CircuitValue::Other(value) => crate::credentials::wipe_json(value),
            CircuitValue::Array(values) => pending.append(values),
            CircuitValue::Object(values) => {
                for (mut key, value) in std::mem::take(values) {
                    key.zeroize();
                    pending.push(value);
                }
            }
            _ => {}
        }
    }
}
fn binding(value: &CircuitValue) -> Result<SqlValue> {
    Ok(match value {
        CircuitValue::Float(value) => SqlValue::Real(*value),
        CircuitValue::Integer(value) => SqlValue::Integer(
            value
                .to_string()
                .parse()
                .map_err(|_| failure(ErrorKind::Overflow))?,
        ),
        CircuitValue::Bool(value) => SqlValue::Integer(i64::from(*value)),
        CircuitValue::Other(value) => sql_value(value)?,
        _ => return Err(failure(ErrorKind::Programming)),
    })
}

struct Normalized(Filters);
impl Drop for Normalized {
    fn drop(&mut self) {
        for (mut key, mut value) in std::mem::take(&mut self.0) {
            key.zeroize();
            wipe(&mut value);
        }
    }
}

/// Python int(str), using the existing pinned decimal table. Integer JSON
/// tokens retain arbitrary precision until SQLite binding (or the source cap).
pub(crate) fn integer(value: &CircuitValue) -> Option<BigInt> {
    match value {
        CircuitValue::Integer(value) => Some(value.clone()),
        CircuitValue::Other(Value::String(value)) => {
            let value = value.trim_matches(char::is_whitespace);
            let negative = value.starts_with('-');
            let value = value.strip_prefix(['+', '-']).unwrap_or(value);
            let mut digits = String::new();
            let mut previous_digit = false;
            for character in value.chars() {
                if let Some(digit) = decimal(character) {
                    digits.push(char::from(b'0' + digit as u8));
                    previous_digit = true;
                } else if character == '_' && previous_digit {
                    previous_digit = false;
                } else {
                    return None;
                }
            }
            if !previous_digit || digits.len() > 4300 {
                return None;
            }
            let number: BigInt = digits.parse().ok()?;
            Some(if negative { -number } else { number })
        }
        _ => None,
    }
}
fn integer_json(value: BigInt) -> Value {
    Value::Number(value.to_string().parse().expect("BigInt is a JSON integer"))
}
fn normalize(filters: &CircuitValue, operation: QueryOperation) -> Result<Normalized> {
    let filters = filters.as_object().ok_or_else(|| {
        invalid(
            "Search filters must be a JSON object",
            "invalid_type",
            "$",
            Some(filters),
            "JSON object",
            vec![],
        )
    })?;
    let valid = operation.filters();
    let mut unknown: Vec<&str> = filters
        .keys()
        .map(String::as_str)
        .filter(|key| !valid.contains(key))
        .collect();
    unknown.sort_unstable();
    if let Some(&field) = unknown.first() {
        // Unknown names are untrusted too. Do not reflect arbitrary supplied
        // keys into diagnostics; a short identifier suffices for field repair.
        let safe = |name: &str| {
            name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        let names = unknown
            .iter()
            .take(16)
            .map(|name| if safe(name) { *name } else { "<unrecognized>" })
            .collect::<Vec<_>>()
            .join(", ");
        let safe_field = if safe(field) { field } else { "<unrecognized>" };
        let message = if operation == QueryOperation::Facets {
            format!("unknown facet filter(s): {names}")
        } else {
            format!(
                "unknown filter(s): {names}; valid filters: {}",
                valid.join(", ")
            )
        };
        return Err(invalid(
            message,
            "unknown_filter",
            safe_field,
            filters.get(field),
            "Use a filter from alternatives; requests are never silently corrected",
            valid.iter().map(|s| (*s).into()).collect(),
        ));
    }
    let mut output = Normalized(filters.clone());
    for (key, value) in &mut output.0 {
        if INTEGER.contains(&key.as_str()) {
            let number = integer(value).ok_or_else(|| {
                invalid(
                    format!("{key} must be an integer"),
                    "invalid_integer",
                    key,
                    Some(value),
                    "integer or decimal integer string",
                    vec![],
                )
            })?;
            let minimum = match key.as_str() {
                "limit" => 1,
                "offset" => 0,
                _ => i64::MIN,
            };
            if number < BigInt::from(minimum) {
                return Err(invalid(
                    format!("{key} must be at least {minimum}"),
                    "out_of_range",
                    key,
                    Some(value),
                    format!("integer at least {minimum}"),
                    vec![],
                ));
            }
            if key != "limit" && number > BigInt::from(i64::MAX) {
                return Err(invalid(
                    format!("{key} exceeds the SQLite integer range"),
                    "out_of_range",
                    key,
                    Some(value),
                    "integer at most 9223372036854775807",
                    vec![],
                ));
            }
            *value = CircuitValue::Integer(if key == "limit" {
                number.min(BigInt::from(500))
            } else {
                number
            });
        } else if text(value).is_none_or(str::is_empty) {
            return Err(invalid(
                format!("{key} must be a non-empty string"),
                "invalid_type",
                key,
                Some(value),
                "non-empty string",
                vec![],
            ));
        }
    }
    if let Some(CircuitValue::Other(Value::String(method))) = output.0.get_mut("method") {
        *method = uppercase(method);
    }
    if let Some(CircuitValue::Other(Value::String(class))) = output.0.get_mut("status_class") {
        class.make_ascii_lowercase();
        if !["2xx", "3xx", "4xx", "5xx"].contains(&class.as_str()) {
            return Err(invalid(
                "status_class must be one of: 2xx, 3xx, 4xx, 5xx",
                "invalid_enum",
                "status_class",
                filters.get("status_class"),
                "HTTP response status class",
                ["2xx", "3xx", "4xx", "5xx"].map(str::to_owned).into(),
            ));
        }
    }
    for (low, high) in [("status_min", "status_max"), ("from_ts", "to_ts")] {
        if let (Some(a), Some(b)) = (
            output.0.get(low).and_then(integer),
            output.0.get(high).and_then(integer),
        ) && a > b
        {
            return Err(invalid(
                format!("{low} must not exceed {high}"),
                "invalid_combination",
                low,
                filters.get(low),
                format!("{low} <= {high}"),
                vec![high.into()],
            ));
        }
    }
    if operation.body_search() {
        for &field in operation.required_filters() {
            if !output.0.contains_key(field) {
                return Err(invalid(
                    format!("{field} required"),
                    "required_filter",
                    field,
                    None,
                    "non-empty string",
                    vec![],
                ));
            }
        }
        if output
            .0
            .get("query")
            .and_then(text)
            .is_some_and(|s| s.chars().all(python_whitespace))
        {
            return Err(invalid(
                "query must contain a search term",
                "invalid_value",
                "query",
                filters.get("query"),
                "at least one non-whitespace search term",
                vec![],
            ));
        }
    }
    Ok(output)
}

#[derive(Default)]
struct Selection {
    clauses: Vec<String>,
    values: Vec<CircuitValue>,
}
impl Drop for Selection {
    fn drop(&mut self) {
        for value in &mut self.values {
            wipe(value);
        }
    }
}
impl Selection {
    fn add(&mut self, clause: impl Into<String>, value: CircuitValue) {
        self.clauses.push(clause.into());
        self.values.push(value);
    }
    fn exact(&mut self, filters: &Filters, keys: &[&str], prefix: &str) {
        for &key in keys {
            if let Some(value) = filters.get(key).filter(|value| !is_null(value)) {
                self.add(format!("{prefix}{key} = ?"), value.clone());
            }
        }
    }
    fn time(&mut self, filters: &Filters, prefix: &str) {
        for (key, operator) in [("from_ts", ">="), ("to_ts", "<=")] {
            if let Some(value) = filters.get(key).filter(|value| !is_null(value)) {
                self.add(format!("{prefix}ts_start {operator} ?"), value.clone());
            }
        }
    }
    fn where_sql(&self) -> String {
        if self.clauses.is_empty() {
            "1=1".into()
        } else {
            self.clauses.join(" AND ")
        }
    }
    fn params(&self) -> Result<SqlParams> {
        let mut output = SqlParams(Vec::with_capacity(self.values.len()));
        for value in &self.values {
            output.0.push(binding(value)?);
        }
        Ok(output)
    }
    fn page(&mut self, filters: &Filters, default: i64, lookahead: bool) -> Result<()> {
        let limit = filters
            .get("limit")
            .cloned()
            .unwrap_or_else(|| CircuitValue::from(default));

        let capped = match limit
            .compare(&CircuitValue::from(500))
            .map_err(|_| failure(ErrorKind::Type))?
        {
            Some(Ordering::Greater) => CircuitValue::from(500),
            _ => limit,
        };
        self.values.extend([
            CircuitValue::Integer(
                integer(&capped).expect("validated limit") + BigInt::from(u8::from(lookahead)),
            ),
            filters
                .get("offset")
                .cloned()
                .unwrap_or_else(|| CircuitValue::from(0)),
        ]);
        Ok(())
    }
}
fn rows(connection: &Connection, sql: &str, params: &SqlParams) -> Result<Vec<Value>> {
    let mut statement = connection.prepare(sql)?;
    let mut cursor = statement.query(params_from_iter(&params.0))?;
    let mut result = Vec::new();
    while let Some(row) = cursor.next()? {
        result.push(Value::Object(row_map(row)?));
    }
    Ok(result)
}

impl FlowStore {
    /// One authorized query with at most one additional row for pagination.
    /// Diagnostics are derived from the input and this page, never broader reads.
    pub fn query_page(&self, operation: QueryOperation, input: &CircuitValue) -> Result<Value> {
        let filters = normalize(input, operation)?;
        let filters = &filters.0;
        let mut results = match operation {
            QueryOperation::Search => self.search_rows(filters, true)?,
            QueryOperation::Endpoints => self.endpoint_rows(filters, true)?,
            QueryOperation::Facets => self.facet_rows(filters)?,
            _ => self.body_rows(filters, operation == QueryOperation::RequestBodies, true)?,
        };
        let limit = filters
            .get("limit")
            .and_then(integer)
            .and_then(|v| i64::try_from(v).ok())
            .unwrap_or(operation.default_limit());
        let offset = filters
            .get("offset")
            .and_then(integer)
            .and_then(|v| i64::try_from(v).ok())
            .unwrap_or(0);
        let mut page = json!({"kind":"none"});
        let empty = if let Some(rows) = results.as_array_mut() {
            let has_more = rows.len() > limit as usize;
            rows.truncate(limit as usize);
            page = json!({"kind":"offset","limit":limit,"offset":offset,"returned":rows.len(),"has_more":has_more,
                "next_offset":if has_more {offset.checked_add(rows.len() as i64)} else {None},
                "order":operation.order(),"consistency":"Offsets are stable only while matching records are unchanged"});
            rows.is_empty()
        } else {
            results
                .as_object()
                .expect("facet dimensions")
                .values()
                .all(|v| v.as_array().is_some_and(Vec::is_empty))
        };
        let mut effective = Map::new();
        for (name, value) in filters
            .iter()
            .filter(|(name, _)| name.as_str() != "evidence_owner")
        {
            let safe = if INTEGER.contains(&name.as_str()) {
                integer_json(integer(value).expect("normalized integer"))
            } else if name == "status_class"
                || (name == "method"
                    && text(value).is_some_and(|s| {
                        [
                            "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT",
                            "TRACE",
                        ]
                        .contains(&s)
                    }))
            {
                json!(text(value))
            } else {
                json!({"value_redacted":true,"value_type":"string"})
            };
            effective.insert(name.clone(), safe);
        }
        if operation != QueryOperation::Facets {
            effective.insert("limit".into(), json!(limit));
            effective.insert("offset".into(), json!(offset));
        }
        let mut supplied: Vec<_> = filters
            .keys()
            .filter(|n| n.as_str() != "evidence_owner")
            .cloned()
            .collect();
        supplied.sort_unstable();
        let mut defaulted = Vec::new();
        if operation != QueryOperation::Facets {
            for name in ["limit", "offset"] {
                if !filters.contains_key(name) {
                    defaulted.push(name);
                }
            }
        }
        let clamped = input
            .as_object()
            .and_then(|v| v.get("limit"))
            .and_then(integer)
            .is_some_and(|v| v > BigInt::from(500));
        let mut hints = Vec::new();
        if empty {
            hints.push(json!({"code":"no_matching_records","kind":"observed","message":"This query returned zero matching records. This does not establish that no traffic occurred or was captured."}));
            hints.push(json!({"code":"check_filters","kind":"possible","message":"Check supplied time bounds (Unix milliseconds UTC, inclusive), attribution filters and page offset. A less restrictive query may match within the same authorized scope.",
                "example":{"method":"POST","path":QueryOperation::Search.path(),"filters":{"limit":20}}}));
            hints.push(json!({"code":"capture_state_unavailable","kind":"unavailable","message":"This query does not establish capture availability, retention history, missing attribution or another principal's records. Inspect authorized capture evidence separately."}));
        }
        let mut body = json!({"schema_version":1,"effective_query":{"filters":effective,"supplied_fields":supplied,"defaulted_fields":defaulted,"limit_clamped":clamped,
            "visibility":{"kind":"caller_evidence_owner","source":"trusted_identity"}},"pagination":page,"hints":hints});
        if operation == QueryOperation::Facets {
            body["facets"] = results;
        } else {
            let count = results.as_array().expect("collection rows").len();
            body["count"] = json!(count);
            body[if operation == QueryOperation::Endpoints {
                "endpoints"
            } else {
                "flows"
            }] = results;
        }
        Ok(body)
    }

    pub fn search_flows(&self, filters: &CircuitValue) -> Result<Value> {
        let filters = normalize(filters, QueryOperation::Search)?;
        self.search_rows(&filters.0, false)
    }
    fn search_rows(&self, filters: &Filters, lookahead: bool) -> Result<Value> {
        let mut selection = Selection::default();
        selection.exact(filters, CONTEXT_EXACT, "");
        selection.exact(filters, FLOW_EXACT, "");
        selection.exact(filters, SEARCH_ONLY_EXACT, "");
        for (key, clause, count) in [
            ("path_contains", "path LIKE ?", 1),
            (
                "text_contains",
                "(response_body_text_preview LIKE ? OR request_body_text_preview LIKE ?)",
                2,
            ),
        ] {
            if let Some(CircuitValue::Other(Value::String(value))) = filters.get(key) {
                selection.clauses.push(clause.into());
                for _ in 0..count {
                    selection.values.push(text_value(format!("%{value}%")));
                }
            }
        }
        for (key, operator) in [("status_min", ">="), ("status_max", "<=")] {
            if let Some(value) = filters.get(key) {
                selection.add(format!("status_code {operator} ?"), value.clone());
            }
        }
        if let Some(CircuitValue::Other(Value::String(class))) = filters.get("status_class") {
            let low = i64::from(class.as_bytes()[0] - b'0') * 100;
            selection.add("status_code >= ?", low.into());
            selection.add("status_code <= ?", (low + 99).into());
        }
        for (key, column) in [
            ("response_header_contains", "response_headers_json"),
            ("request_header_contains", "request_headers_json"),
        ] {
            if let Some(CircuitValue::Other(Value::String(value))) = filters.get(key) {
                selection.add(format!("{column} LIKE ?"), text_value(format!("%{value}%")));
            }
        }
        if let Some(CircuitValue::Other(Value::String(tag))) = filters.get("tag") {
            if let Some((name, value)) = tag.split_once(':') {
                selection.add(
                    "id IN (SELECT flow_id FROM flow_tags WHERE tag = ? AND value = ?)",
                    text_value(name),
                );
                selection.values.push(text_value(value));
            } else {
                selection.add(
                    "id IN (SELECT flow_id FROM flow_tags WHERE tag = ?)",
                    text_value(tag.clone()),
                );
            }
        }
        selection.time(filters, "");
        if let Some(CircuitValue::Other(Value::String(path))) = filters.get("path") {
            selection.add("path LIKE ?", text_value(format!("%{path}%")));
        }
        if let Some(CircuitValue::Other(Value::String(query))) = filters.get("q") {
            selection.clauses.push("(path LIKE ? OR host LIKE ? OR full_url LIKE ? OR response_body_text_preview LIKE ? OR request_body_text_preview LIKE ?)".into());
            for _ in 0..5 {
                selection.values.push(text_value(format!("%{query}%")));
            }
        }
        selection.page(filters, 50, lookahead)?;
        let sql = format!(
            "SELECT {SUMMARY} FROM flows WHERE {} ORDER BY ts_start DESC, id DESC LIMIT ? OFFSET ?",
            selection.where_sql()
        );
        let mut result = rows(&*self.lock()?, &sql, &selection.params()?)?;
        for row in &mut result {
            let row = row.as_object_mut().expect("selected row object");
            let preview = row
                .shift_remove("response_body_text_preview")
                .unwrap_or(Value::Null);
            let preview = preview.as_str().unwrap_or_default();
            let mut characters = preview.chars();
            let mut preview: String = characters.by_ref().take(512).collect();
            if characters.next().is_some() {
                preview.push_str("...");
            }
            row.insert("response_preview".into(), preview.into());
        }
        Ok(Value::Array(result))
    }

    pub fn get_endpoints(&self, filters: &CircuitValue) -> Result<Value> {
        let filters = normalize(filters, QueryOperation::Endpoints)?;
        self.endpoint_rows(&filters.0, false)
    }
    fn endpoint_rows(&self, filters: &Filters, lookahead: bool) -> Result<Value> {
        let mut selection = Selection::default();
        selection.exact(filters, CONTEXT_EXACT, "");
        selection.time(filters, "");
        selection.page(filters, 100, lookahead)?;
        let sql = format!(
            "SELECT method, host, path, COUNT(*) as count, MAX(ts_start) as last_seen,
            GROUP_CONCAT(DISTINCT status_code) as status_codes FROM flows WHERE {}
            GROUP BY method, host, path ORDER BY count DESC, method ASC, host ASC, path ASC LIMIT ? OFFSET ?",
            selection.where_sql()
        );
        let mut result = rows(&*self.lock()?, &sql, &selection.params()?)?;
        for row in &mut result {
            let row = row.as_object_mut().expect("selected row object");
            let codes = row.shift_remove("status_codes").unwrap_or(Value::Null);
            let codes = codes
                .as_str()
                .unwrap_or_default()
                .split(',')
                .filter(|value| !value.is_empty())
                .map(|value| {
                    integer(&text_value(value))
                        .map(integer_json)
                        .ok_or_else(|| failure(ErrorKind::Value))
                })
                .collect::<Result<Vec<_>>>()?;
            row.insert("status_codes".into(), Value::Array(codes));
        }
        Ok(Value::Array(result))
    }

    pub fn get_facets(&self, filters: &CircuitValue) -> Result<Value> {
        let filters = normalize(filters, QueryOperation::Facets)?;
        self.facet_rows(&filters.0)
    }
    fn facet_rows(&self, filters: &Filters) -> Result<Value> {
        let mut selection = Selection::default();
        selection.exact(filters, CONTEXT_EXACT, "");
        selection.exact(filters, FLOW_EXACT, "");
        selection.time(filters, "");
        let params = selection.params()?;
        let connection = self.lock()?;
        let mut result = Map::new();
        for &dimension in DIMENSIONS {
            let sql = format!(
                "SELECT {dimension} AS value, COUNT(*) AS count, MAX(ts_start) AS last_seen
                FROM flows WHERE {} AND {dimension} IS NOT NULL GROUP BY {dimension}
                ORDER BY count DESC, value ASC",
                selection.where_sql()
            );
            result.insert(
                dimension.into(),
                Value::Array(rows(&connection, &sql, &params)?),
            );
        }
        Ok(Value::Object(result))
    }

    pub fn search_bodies(&self, filters: &CircuitValue) -> Result<Value> {
        self.body_query(filters, QueryOperation::ResponseBodies)
    }
    pub fn search_request_bodies(&self, filters: &CircuitValue) -> Result<Value> {
        self.body_query(filters, QueryOperation::RequestBodies)
    }
    fn body_query(&self, filters: &CircuitValue, operation: QueryOperation) -> Result<Value> {
        let filters = normalize(filters, operation)?;
        self.body_rows(
            &filters.0,
            operation == QueryOperation::RequestBodies,
            false,
        )
    }
    fn body_rows(&self, filters: &Filters, request: bool, lookahead: bool) -> Result<Value> {
        let query = text(filters.get("query").expect("validated required query"))
            .expect("validated string");
        let tokens: Vec<String> = query
            .split(python_whitespace)
            .filter(|value| !value.is_empty())
            .map(|value| format!("\"{}\"", value.replace('"', "\"\"")))
            .collect();
        let query = if tokens.is_empty() {
            query.into()
        } else {
            tokens.join(" ")
        };
        let mut selection = Selection::default();
        selection.exact(filters, CONTEXT_EXACT, "f.");
        selection.time(filters, "f.");
        for key in ["host", "path"] {
            if let Some(value) = filters.get(key).filter(|value| value.truthy()) {
                selection.add(format!("f.{key} = ?"), value.clone());
            }
        }
        selection.values.push(text_value(query));
        selection.page(filters, 50, lookahead)?;
        let (table, column) = if request {
            ("flow_request_fts", "request_body_text")
        } else {
            ("flow_fts", "response_body_text")
        };
        let sql = format!(
            "SELECT {FTS_SUMMARY}, snippet({table}, 7, '<mark>', '</mark>', '...', 64) as snippet
            FROM {table} fts JOIN flows f ON f.id = fts.flow_id WHERE {} AND fts.{column} MATCH ?
            ORDER BY f.ts_start DESC, f.id DESC LIMIT ? OFFSET ?",
            selection.where_sql()
        );
        Ok(Value::Array(rows(
            &*self.lock()?,
            &sql,
            &selection.params()?,
        )?))
    }
}
