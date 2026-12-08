//! Exact selected intent. References identify bytes; they grant no access or effects.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecordRef {
    pub owner: String,
    pub set: String,
    pub id: String,
}

impl RecordRef {
    fn validate(&self) -> Result<(), WorkError> {
        if self.owner.trim().is_empty()
            || self.id.trim().is_empty()
            || !self.set.strip_prefix("sha256:").is_some_and(|s| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        {
            return Err(invalid(
                "record references require owner, id and set sha256:<64 lowercase hex digits>",
            ));
        }
        Ok(())
    }
}

/// Hash the decoded UTF-8 bytes exactly, without JSON normalization.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Input {
    pub reference: RecordRef,
    pub record_set_base64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordSet {
    schema: String,
    records: Vec<Record>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    id: String,
    #[serde(rename = "type")]
    record_type: String,
    data: Box<serde_json::value::RawValue>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Criterion {
    pub id: String,
    pub requirement: String,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(crate) enum RecordLink {
    Exact(RecordRef),
    Local { local: String },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Context {
    pub outcome: String,
    pub criteria: Vec<Criterion>,
    #[serde(default)]
    pub constraints: Vec<String>,
    pub profile: Option<RecordLink>,
    #[serde(default)]
    pub inputs: Vec<RecordLink>,
}

impl Input {
    pub(crate) fn from_bytes(owner: String, id: String, bytes: &[u8]) -> Self {
        Self {
            reference: RecordRef {
                owner,
                id,
                set: format!("sha256:{}", crate::policy::checks::content_digest(bytes)),
            },
            record_set_base64: STANDARD.encode(bytes),
        }
    }
    pub(super) fn context(&self) -> Result<Context, WorkError> {
        self.reference.validate()?;
        let bytes = STANDARD
            .decode(&self.record_set_base64)
            .map_err(|_| invalid("record_set_base64 must encode a UTF-8 record set"))?;
        if self.reference.set != format!("sha256:{}", crate::policy::checks::content_digest(&bytes))
        {
            return Err(invalid(
                "record set digest does not match the decoded exact bytes",
            ));
        }
        let set: RecordSet = serde_json::from_slice(&bytes)
            .map_err(|e| invalid(&format!("invalid record set: {e}")))?;
        if set.schema != "safeyolo.record-set/v1" {
            return Err(invalid("record set schema must be safeyolo.record-set/v1"));
        }
        let mut ids = std::collections::BTreeSet::new();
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
        let record = set
            .records
            .iter()
            .find(|r| r.id == self.reference.id)
            .ok_or_else(|| invalid("selected context record is absent from the record set"))?;
        if record.record_type != "safeyolo.work-context/v1" {
            return Err(invalid(
                "selected record type must be safeyolo.work-context/v1",
            ));
        }
        let context: Context = serde_json::from_str(record.data.get())
            .map_err(|e| invalid(&format!("invalid selected context: {e}")))?;
        if context.outcome.trim().is_empty() {
            return Err(invalid("selected context outcome must be nonempty"));
        }
        let mut criteria = std::collections::BTreeSet::new();
        for criterion in &context.criteria {
            if criterion.id.trim().is_empty()
                || criterion.requirement.trim().is_empty()
                || !criteria.insert(&criterion.id)
            {
                return Err(invalid(
                    "criterion IDs must be nonempty and distinct; requirements must be nonempty",
                ));
            }
        }
        for reference in context.profile.iter().chain(&context.inputs) {
            match reference {
                RecordLink::Exact(reference) => reference.validate()?,
                RecordLink::Local { local } if ids.contains(local) => {}
                RecordLink::Local { .. } => {
                    return Err(invalid(
                        "local context references must name a record in the same exact set",
                    ));
                }
            }
        }
        Ok(context)
    }
}

// Requiring the field distinguishes an explicit clear from an omitted operand.
pub(super) fn required_input<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Input>, D::Error> {
    Option::deserialize(deserializer)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub generation: i64,
    pub reference: Option<RecordRef>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Selection {
    pub record: Option<Input>,
    pub author: subjects::Principal,
    pub reason: String,
    pub selected_at: i64,
}

pub(super) fn binding(work: &Work) -> Binding {
    Binding {
        generation: work.context_generation,
        reference: work
            .selected_context
            .as_ref()
            .and_then(|s| s.record.as_ref())
            .map(|r| r.reference.clone()),
    }
}

pub(super) fn describe(work: &Work, value: &mut Value) -> Result<(), WorkError> {
    if let Some(record) = work
        .selected_context
        .as_ref()
        .and_then(|s| s.record.as_ref())
    {
        value["selected_context"]["data"] = serde_json::to_value(record.context()?)?;
    }
    Ok(())
}

pub(super) fn expect(work: &Work, expected: Option<i64>) -> Result<(), WorkError> {
    if expected.unwrap_or(0) != work.context_generation {
        return Err(conflict(
            "stale selected context; read current Work and its exact selected context, reconcile the retained result before publishing or completing, and use explicit continuation if further completed-work execution is needed",
        ));
    }
    Ok(())
}

pub(super) fn select(
    work: &mut Work,
    actor: Actor<'_>,
    expected_context_generation: i64,
    input: Option<Input>,
    reason: String,
    at: i64,
) -> Result<(), WorkError> {
    acceptance::requirements_authority(
        work,
        actor,
        work.acceptance_requirements
            .as_ref()
            .map_or(0, |r| r.version),
    )?;
    if work.check.is_some() || work.challenge.is_some() {
        return Err(invalid(
            "select context on the root Work; review subjects retain their exact context",
        ));
    }
    expect(work, Some(expected_context_generation))?;
    subjects::evidence(&reason, &[])?;
    if let Some(input) = &input {
        input.context()?;
    }
    let selection = Selection {
        record: input,
        author: actor.principal(),
        reason,
        selected_at: at,
    };
    subjects::record_bound(&selection)?;
    work.context_generation = work
        .context_generation
        .checked_add(1)
        .ok_or_else(|| conflict("context generation cannot advance"))?;
    work.selected_context = Some(selection);
    // This changes satisfaction, never execution, claims, or earlier decisions.
    Ok(())
}
