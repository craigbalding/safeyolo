//! Exact selected intent. References identify bytes; they grant no access or effects.
use super::*;

pub(crate) use safeyolo_records::{RecordLink, RecordRef};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Input {
    pub reference: RecordRef,
    #[serde(default)]
    pub record_set_base64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Criterion {
    pub id: String,
    pub requirement: String,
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
    #[serde(default)]
    pub dimensions: std::collections::BTreeMap<String, Value>,
}

impl Input {
    pub(crate) fn from_bytes(owner: String, id: String, bytes: &[u8]) -> Self {
        let input = safeyolo_records::Input::from_bytes(owner, id, bytes);
        Self {
            reference: input.reference,
            record_set_base64: input.record_set_base64,
        }
    }
    pub(super) fn context(&self) -> Result<Context, WorkError> {
        self.reference.validate()?;
        let (_, set) =
            safeyolo_records::decode_set(&self.record_set_base64, Some(&self.reference.set))?;
        let ids: std::collections::BTreeSet<_> =
            set.records.iter().map(|record| &record.id).collect();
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<Input>,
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

// Keep the exact selection operands together at the authority boundary.
#[allow(clippy::too_many_arguments)]
pub(super) fn select(
    conn: &Connection,
    work: &mut Work,
    actor: Actor<'_>,
    expected_context_generation: i64,
    mut input: Option<Input>,
    reason: String,
    at: i64,
    policy: Option<&crate::policy::Policy>,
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
    if let Some(input) = &mut input {
        super::super::records::resolve_context(conn, actor, input, policy)?;
        input.context()?;
    }
    let profile = super::assessment::select_profile(conn, actor, input.as_ref(), policy)?;
    let selection = Selection {
        record: input,
        profile,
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
