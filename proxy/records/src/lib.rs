//! Exact immutable records. The adapter supplies the authenticated custody view.
//! Neither records, indexes, receipts nor imported attribution confer authority.
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub mod assessment;
mod query;
mod store;
pub use query::{ExportOptions, Query};
pub use store::{Acquisition, Collector, Principal, Store, View};
pub const SCHEMA: &str = include_str!("schema.sql");
pub const MAX_SET_BYTES: usize = 256 * 1024;
pub const MAX_EXPORT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PAGE: usize = 200;

#[derive(Debug)]
pub struct Error(pub u16, pub String);
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.1)
    }
}
impl std::error::Error for Error {}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self(503, format!("record store unavailable: {e}"))
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self(400, format!("invalid record document: {e}"))
    }
}
fn invalid(message: &str) -> Error {
    Error(400, message.into())
}
fn conflict(message: &str) -> Error {
    Error(409, message.into())
}
fn valid_pointer(pointer: &str) -> bool {
    if !pointer.is_empty() && !pointer.starts_with('/') {
        return false;
    }
    let mut bytes = pointer.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'~' && !matches!(bytes.next(), Some(b'0' | b'1')) {
            return false;
        }
    }
    true
}
pub fn digest(bytes: &[u8]) -> String {
    let hash = ring::digest::digest(&ring::digest::SHA256, bytes);
    format!(
        "sha256:{}",
        hash.as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}
pub fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRef {
    pub owner: String,
    pub set: String,
    pub id: String,
}
impl RecordRef {
    pub fn validate(&self) -> Result<(), Error> {
        if self.owner.trim().is_empty() || self.id.trim().is_empty() || !valid_digest(&self.set) {
            return Err(invalid(
                "record references require owner, id and set sha256:<64 lowercase hex digits>",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum RecordLink {
    Exact(RecordRef),
    Local { local: String },
}
impl RecordLink {
    pub fn resolve(&self, owner: &str, set: &str) -> RecordRef {
        match self {
            Self::Exact(reference) => reference.clone(),
            Self::Local { local } => RecordRef {
                owner: owner.into(),
                set: set.into(),
                id: local.clone(),
            },
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypedLink {
    pub relation: String,
    pub target: RecordLink,
}

/// JSON pointers select exact reference values. A final /* selects array members.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferencePosition {
    pub pointer: String,
    pub relation: String,
}

/// Optional shared statements. The type does not establish truth or acceptance.
pub const SHARED_TYPES: &[&str] = &[
    "safeyolo.intent/v1",
    "safeyolo.criterion/v1",
    "safeyolo.source/v1",
    "safeyolo.observation/v1",
    "safeyolo.claim/v1",
    "safeyolo.assumption/v1",
    "safeyolo.question/v1",
    "safeyolo.decision/v1",
    "safeyolo.assessment/v1",
];
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    Observed,
    Reported,
    Inferred,
    Assumed,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub text: String,
    #[serde(default)]
    pub basis: Vec<RecordLink>,
    pub reported_author: Option<Value>,
    pub basis_kind: Option<Basis>,
    #[serde(default)]
    pub material: bool,
    pub consequences: Option<String>,
    pub resolution_condition: Option<String>,
    pub resolution: Option<RecordLink>,
    pub proceed_decision: Option<RecordLink>,
    #[serde(default)]
    pub dependencies: Vec<assessment::Dependency>,
    #[serde(default)]
    pub used_by: Vec<RecordLink>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub id: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub data: Box<serde_json::value::RawValue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<TypedLink>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supersedes: Vec<RecordLink>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordSet {
    pub schema: String,
    pub records: Vec<Record>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reference_schemas: BTreeMap<String, Vec<ReferencePosition>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Edge {
    pub source: RecordRef,
    pub relation: String,
    pub target: RecordRef,
}
pub struct IndexedRecord {
    pub id: String,
    pub record_type: String,
    pub complete: bool,
    pub edges: Vec<Edge>,
}

impl RecordSet {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_SET_BYTES {
            return Err(invalid("record set exceeds 262144 exact bytes"));
        }
        let set: Self = serde_json::from_slice(bytes)?;
        if set.schema != "safeyolo.record-set/v1" {
            return Err(invalid("record set schema must be safeyolo.record-set/v1"));
        }
        let mut ids = BTreeSet::new();
        for record in &set.records {
            if record.id.trim().is_empty()
                || !ids.insert(&record.id)
                || record.record_type.trim().is_empty()
            {
                return Err(invalid(
                    "record IDs must be nonempty and distinct; record types must be nonempty",
                ));
            }
        }
        // Validate every declared position, even for an unused type.
        for positions in set.reference_schemas.values() {
            for position in positions {
                if !valid_pointer(
                    position
                        .pointer
                        .strip_suffix("/*")
                        .unwrap_or(&position.pointer),
                ) || position.relation.trim().is_empty()
                {
                    return Err(invalid(
                        "reference positions require a valid JSON pointer and nonempty relation; a final /* selects array members",
                    ));
                }
            }
        }
        set.index("validation", &digest(bytes))?;
        Ok(set)
    }

    pub fn index(&self, owner: &str, set_digest: &str) -> Result<Vec<IndexedRecord>, Error> {
        let ids: BTreeSet<_> = self.records.iter().map(|r| r.id.as_str()).collect();
        let mut indexed = Vec::new();
        for record in &self.records {
            let source = RecordRef {
                owner: owner.into(),
                set: set_digest.into(),
                id: record.id.clone(),
            };
            let mut links = record.references.clone();
            links.extend(record.supersedes.iter().cloned().map(|target| TypedLink {
                relation: "supersedes".into(),
                target,
            }));
            let context = record.record_type == "safeyolo.work-context/v1";
            let statement = SHARED_TYPES.contains(&record.record_type.as_str());
            let assessment_links = assessment::links(record)?;
            let assessment = assessment_links.is_some();
            links.extend(assessment_links.unwrap_or_default());
            if statement {
                let data: Statement = serde_json::from_str(record.data.get())?;
                if data.text.trim().is_empty() {
                    return Err(invalid("shared statement text must be nonempty"));
                }
                for dependency in data.dependencies {
                    if !valid_pointer(&dependency.part) {
                        return Err(invalid("dependency parts must be valid JSON pointers"));
                    }
                    links.push(TypedLink {
                        relation: assessment::use_relation(&dependency.part),
                        target: dependency.reference,
                    });
                    links.extend(dependency.selection.map(|target| TypedLink {
                        relation: "selected_revision".into(),
                        target,
                    }));
                }
            }
            let positions = if context {
                vec![
                    ReferencePosition {
                        pointer: "/profile".into(),
                        relation: "profile".into(),
                    },
                    ReferencePosition {
                        pointer: "/inputs/*".into(),
                        relation: "input".into(),
                    },
                ]
            } else if statement {
                vec![
                    ReferencePosition {
                        pointer: "/basis/*".into(),
                        relation: "basis".into(),
                    },
                    ReferencePosition {
                        pointer: "/used_by/*".into(),
                        relation: "used_by".into(),
                    },
                    ReferencePosition {
                        pointer: "/resolution".into(),
                        relation: "resolution".into(),
                    },
                    ReferencePosition {
                        pointer: "/proceed_decision".into(),
                        relation: "proceed_decision".into(),
                    },
                ]
            } else {
                self.reference_schemas
                    .get(&record.record_type)
                    .cloned()
                    .unwrap_or_default()
            };
            let data: Value = serde_json::from_str(record.data.get())?;
            for position in positions {
                let values: Vec<&Value> = if let Some(pointer) = position.pointer.strip_suffix("/*")
                {
                    match data.pointer(pointer) {
                        None | Some(Value::Null) => Vec::new(),
                        Some(Value::Array(values)) => values.iter().collect(),
                        Some(_) => {
                            return Err(invalid("reference position with /* must select an array"));
                        }
                    }
                } else {
                    data.pointer(&position.pointer)
                        .filter(|v| !v.is_null())
                        .into_iter()
                        .collect()
                };
                for value in values {
                    links.push(TypedLink {
                        relation: position.relation.clone(),
                        target: serde_json::from_value(value.clone())?,
                    });
                }
            }
            let mut edges = BTreeSet::new();
            for link in links {
                if link.relation.trim().is_empty() {
                    return Err(invalid("reference relation must be nonempty"));
                }
                match &link.target {
                    RecordLink::Local { local } if !ids.contains(local.as_str()) => {
                        return Err(invalid(
                            "local references must name a record in the same exact set",
                        ));
                    }
                    RecordLink::Exact(reference) => reference.validate()?,
                    _ => {}
                }
                edges.insert(Edge {
                    source: source.clone(),
                    relation: link.relation,
                    target: link.target.resolve(owner, set_digest),
                });
            }
            indexed.push(IndexedRecord {
                id: record.id.clone(),
                record_type: record.record_type.clone(),
                complete: context
                    || statement
                    || assessment
                    || self.reference_schemas.contains_key(&record.record_type),
                edges: edges.into_iter().collect(),
            });
        }
        Ok(indexed)
    }
}

pub fn decode_set(encoded: &str, expected: Option<&str>) -> Result<(Vec<u8>, RecordSet), Error> {
    if encoded.len() > MAX_SET_BYTES.div_ceil(3) * 4 {
        return Err(invalid("base64 record set exceeds the exact-byte limit"));
    }
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| invalid("record_set_base64 must encode a UTF-8 record set"))?;
    if expected.is_some_and(|expected| expected != digest(&bytes)) {
        return Err(invalid(
            "record set digest does not match the decoded exact bytes",
        ));
    }
    let set = RecordSet::parse(&bytes)?;
    Ok((bytes, set))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub reference: RecordRef,
    pub record_set_base64: String,
}
impl Input {
    pub fn from_bytes(owner: String, id: String, bytes: &[u8]) -> Self {
        Self {
            reference: RecordRef {
                owner,
                id,
                set: digest(bytes),
            },
            record_set_base64: STANDARD.encode(bytes),
        }
    }
    pub fn parse(&self) -> Result<RecordSet, Error> {
        self.reference.validate()?;
        decode_set(&self.record_set_base64, Some(&self.reference.set)).map(|(_, set)| set)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportSet {
    pub owner: String,
    pub set: String,
    pub record_set_base64: String,
    pub receipts: Vec<Acquisition>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Export {
    pub schema: String,
    pub roots: Vec<RecordRef>,
    pub sets: Vec<ExportSet>,
    pub complete: bool,
    pub gaps: Vec<Value>,
}

pub fn set_summary(owner: &str, set: &str, complete: bool) -> Value {
    json!({"owner":owner,"set":set,"reference_index_complete":complete})
}

#[cfg(test)]
mod assessment_tests;
#[cfg(test)]
mod tests;
