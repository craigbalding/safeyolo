//! Work adapter: selected authority, exact child outputs and current custody.
use super::*;
use safeyolo_records::assessment::{self as structural, Assessment, Profile, Resolved};
use safeyolo_records::{Principal, RecordLink, RecordRef, RecordSet, Store, View};

fn record(input: &context::Input) -> Result<(RecordSet, String, Value), WorkError> {
    let (_, set) =
        safeyolo_records::decode_set(&input.record_set_base64, Some(&input.reference.set))?;
    let selected = set
        .records
        .iter()
        .find(|r| r.id == input.reference.id)
        .ok_or_else(|| invalid("selected record is absent from the exact set"))?;
    let kind = selected.record_type.clone();
    let data = serde_json::from_str(selected.data.get())?;
    Ok((set, kind, data))
}
pub(super) fn validate_input(input: &context::Input) -> Result<(), WorkError> {
    input.reference.validate()?;
    let (_, kind, data) = record(input)?;
    if kind != structural::ASSESSMENT {
        return Err(invalid(
            "assessment must select safeyolo.work-assessment/v1",
        ));
    }
    serde_json::from_value::<Assessment>(data)
        .map_err(|e| invalid(&format!("invalid assessment: {e}")))?;
    Ok(())
}

fn local_profile(input: &context::Input, link: &RecordLink) -> context::Input {
    context::Input {
        reference: link.resolve(&input.reference.owner, &input.reference.set),
        record_set_base64: input.record_set_base64.clone(),
    }
}
pub(super) fn select_profile(
    conn: &Connection,
    actor: Actor<'_>,
    context: Option<&context::Input>,
    policy: Option<&crate::policy::Policy>,
) -> Result<Option<context::Input>, WorkError> {
    let Some(input) = context else {
        return Ok(None);
    };
    let selected = input.context()?;
    let Some(link) = selected.profile else {
        return Ok(None);
    };
    let mut profile = local_profile(input, &link);
    let external = profile.reference.owner != input.reference.owner
        || profile.reference.set != input.reference.set;
    if external {
        profile.record_set_base64.clear();
        match super::super::records::resolve_context(conn, actor, &mut profile, policy) {
            Ok(()) => {}
            Err(WorkError(403 | 404, _)) => return Ok(Some(profile)),
            Err(error) => return Err(error),
        }
    }
    let (_, kind, data) = record(&profile)?;
    if kind == structural::PROFILE {
        let profile: Profile = serde_json::from_value(data)
            .map_err(|e| invalid(&format!("invalid selected profile: {e}")))?;
        profile.validate(
            &selected
                .criteria
                .into_iter()
                .map(|c| c.id)
                .collect::<Vec<_>>(),
        )?;
    }
    // Local bytes already belong to the exact selected context. Only external
    // profile bytes need a retained selection copy; this explicitly shares them.
    Ok(external.then_some(profile))
}

fn profile(
    conn: &Connection,
    work: &Work,
    actor: Actor<'_>,
    policy: Option<&crate::policy::Policy>,
) -> Result<Option<(context::Input, Profile)>, WorkError> {
    let Some(selection) = &work.selected_context else {
        return Ok(None);
    };
    let Some(context) = &selection.record else {
        return Ok(None);
    };
    let Some(link) = context.context()?.profile else {
        return Ok(None);
    };
    let reference = link.resolve(&context.reference.owner, &context.reference.set);
    let mut input = match &selection.profile {
        Some(profile) if profile.reference == reference => profile.clone(),
        _ => local_profile(context, &link),
    };
    if input.record_set_base64.is_empty() {
        super::super::records::resolve_context(conn, actor, &mut input, policy)?;
    }
    let (_, kind, data) = record(&input)?;
    if kind != structural::PROFILE {
        return Ok(None);
    }
    Ok(Some((input, serde_json::from_value(data)?)))
}

struct Resolver<'a> {
    store: Store<'a>,
    view: View,
    inline: Vec<(context::Input, Principal)>,
    cache: std::collections::BTreeMap<RecordRef, Option<Resolved>>,
}
impl Resolver<'_> {
    fn resolve(
        &mut self,
        reference: &RecordRef,
    ) -> Result<Option<Resolved>, safeyolo_records::Error> {
        reference.validate()?;
        if let Some(record) = self.cache.get(reference) {
            return Ok(record.clone());
        }
        // A selected/published inline set shares its bytes with this room.
        let mut value = None;
        for (input, submitter) in &self.inline {
            if input.reference.owner != reference.owner || input.reference.set != reference.set {
                continue;
            }
            let (_, set) =
                safeyolo_records::decode_set(&input.record_set_base64, Some(&reference.set))?;
            if let Some(record) = set.records.iter().find(|r| r.id == reference.id) {
                let indexed = set
                    .index(&reference.owner, &reference.set)?
                    .into_iter()
                    .find(|r| r.id == reference.id)
                    .expect("a record is present in its exact set index");
                value = Some(Resolved {
                    record_type: record.record_type.clone(),
                    data: serde_json::from_str(record.data.get())?,
                    reference_index_complete: indexed.complete,
                    edges: indexed.edges,
                    submitters: vec![submitter.clone()],
                    superseded: false,
                });
            }
            break;
        }
        // Retained references are always checked at their current owning
        // authority. A missing or hidden source is one indistinguishable gap.
        if value.is_none() {
            value = match self.store.assessment_record(&self.view, reference) {
                Ok(record) => Some(record),
                Err(safeyolo_records::Error(404, _)) => None,
                Err(error) => return Err(error),
            };
        }
        self.cache.insert(reference.clone(), value.clone());
        Ok(value)
    }
}

fn exact_child(
    conn: &Connection,
    actor: Actor<'_>,
    output: &structural::ExactOutput,
    policy: Option<&crate::policy::Policy>,
) -> Result<(Work, bool), WorkError> {
    let room: String = conn
        .query_row(
            "SELECT name FROM rooms WHERE room_id=?1",
            [&output.room_id],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| WorkError(404, "unavailable".into()))?;
    authorize_with_policy(conn, &room, actor, false, policy)?;
    let current = current(conn, &output.room_id, &output.work_id)?;
    let document: String = conn.query_row(
        "SELECT document_json FROM coord_work_revisions WHERE room_id=?1 AND work_id=?2 AND json_extract(document_json,'$.target_generation')=?3 AND json_extract(document_json,'$.output.work_version')=version LIMIT 1",
        params![output.room_id,output.work_id,output.target_generation], |r|r.get(0)).optional()?
        .ok_or_else(||WorkError(404,"exact child output unavailable".into()))?;
    let snapshot: Work = serde_json::from_str(&document)?;
    if snapshot.target_ref.as_ref() != Some(&output.target_ref) {
        return Err(WorkError(404, "exact child reference unavailable".into()));
    }
    let is_current = current.target_generation == output.target_generation
        && current
            .output
            .as_ref()
            .is_some_and(|o| o.context == context::binding(&current));
    Ok((snapshot, is_current))
}

fn child(
    conn: &Connection,
    work: &Work,
    actor: Actor<'_>,
    contribution: &structural::Contribution,
    require_current: bool,
    max_records: usize,
    policy: Option<&crate::policy::Policy>,
) -> Result<&'static str, safeyolo_records::Error> {
    let check = || -> Result<&'static str, WorkError> {
        let output = &contribution.output;
        let root = (
            work.room_id.clone(),
            work.work_id.clone(),
            work.target_generation,
        );
        if (
            output.room_id.clone(),
            output.work_id.clone(),
            output.target_generation,
        ) == root
        {
            return Ok("circular parent contribution");
        }
        let (snapshot, is_current) = exact_child(conn, actor, output, policy)?;
        if require_current && !is_current {
            return Ok("selected current-child rule requires the current output and context");
        }
        let dimensions = snapshot
            .selected_context
            .as_ref()
            .and_then(|s| s.record.as_ref())
            .map(|r| r.context())
            .transpose()?
            .map(|c| c.dimensions)
            .unwrap_or_default();
        if contribution
            .dimensions
            .iter()
            .any(|(key, value)| dimensions.get(key) != Some(value))
        {
            return Ok(
                "declared relevance differs from the child's authorized subject, scope or window",
            );
        }
        // Exact generations form the graph. A prior generation of this Work can
        // be useful historical input; a repeated exact generation is a cycle.
        let mut pending = vec![(output.clone(), Vec::<(String, String, i64)>::new())];
        let mut visited = std::collections::BTreeSet::new();
        while let Some((next, mut path)) = pending.pop() {
            let key = (
                next.room_id.clone(),
                next.work_id.clone(),
                next.target_generation,
            );
            if key == root || path.contains(&key) {
                return Ok("circular exact Work contribution");
            }
            if !visited.insert(key.clone()) {
                continue;
            }
            if visited.len() > max_records {
                return Ok("child traversal budget exhausted");
            }
            path.push(key);
            let (source, _) = exact_child(conn, actor, &next, policy)?;
            if let Some(input) = source.output.as_ref().and_then(|o| o.assessment.as_ref()) {
                let (_, _, data) = record(input)?;
                let assessment: Assessment = serde_json::from_value(data)?;
                pending.extend(
                    assessment
                        .contributions
                        .into_iter()
                        .map(|c| (c.output, path.clone())),
                );
            }
        }
        Ok(if is_current { "current" } else { "historical" })
    };
    match check() {
        Ok(state) => Ok(state),
        Err(WorkError(403 | 404, _)) => Ok("child output is missing or unavailable to this caller"),
        Err(WorkError(code, message)) => Err(safeyolo_records::Error(code, message)),
    }
}

pub(super) fn evaluate(
    conn: &Connection,
    work: &Work,
    actor: Actor<'_>,
    at: i64,
    policy: Option<&crate::policy::Policy>,
) -> Result<Option<Value>, WorkError> {
    let (profile_input, profile) = match profile(conn, work, actor, policy) {
        Ok(Some(profile)) => profile,
        Ok(None) => return Ok(None),
        Err(WorkError(403 | 404, _)) => {
            return Ok(Some(json!({"schema":"safeyolo.criterion-evaluation/v1",
            "accounted":false,"eligible":false,"applicability":"unknown","source_update_coverage":"unknown",
            "evaluated_at":at,"criteria":[],"premises":[],"child_outputs":[],"findings_truncated":false,
            "context":context::binding(work),"findings":[{"code":"unavailable_profile","state":"unresolved",
                "detail":"The exact selected profile is missing or unavailable to this caller; no weaker profile is inferred"}]})));
        }
        Err(error) => return Err(error),
    };
    let selection = work.selected_context.as_ref().unwrap();
    let context = selection.record.as_ref().unwrap();
    let selected = context.context()?;
    let input = work.output.as_ref().and_then(|o| o.assessment.as_ref());
    let Some(input) = input else {
        return Ok(Some(
            json!({"schema":"safeyolo.criterion-evaluation/v1","accounted":false,
            "missing_criteria":selected.criteria.iter().map(|c|&c.id).collect::<Vec<_>>(),"criteria":[],"eligible":false,
            "premises":[],"child_outputs":[],"findings_truncated":false,"context":context::binding(work),
            "profile":profile_input.reference,"assessment":null,"submitter":work.output.as_ref().map(|o|&o.producer),
            "applicability":"unknown","source_update_coverage":"unknown","evaluated_at":at,
            "findings":[{"code":"missing_assessment","state":"unresolved","detail":"The selected profile requires an attributable assessment of all selected criteria"}]}),
        ));
    };
    let (_, _, data) = record(input)?;
    let assessment: Assessment = serde_json::from_value(data)?;
    let to_principal = |value: &Value| -> Result<Principal, WorkError> {
        Ok(serde_json::from_value(value.clone())?)
    };
    let mut resolver = Resolver {
        store: Store::new(conn),
        view: super::super::records::view_with_policy(conn, actor, policy)?,
        cache: Default::default(),
        inline: vec![
            (context.clone(), to_principal(&json!(selection.author))?),
            (
                profile_input.clone(),
                to_principal(&json!(selection.author))?,
            ),
            (
                input.clone(),
                to_principal(&work.output.as_ref().unwrap().producer)?,
            ),
        ],
    };
    let inputs = selected
        .inputs
        .iter()
        .map(|link| link.resolve(&context.reference.owner, &context.reference.set))
        .collect::<Vec<_>>();
    let mut result = structural::evaluate(
        &context.reference,
        &profile_input.reference,
        &selected
            .criteria
            .into_iter()
            .map(|c| c.id)
            .collect::<Vec<_>>(),
        &inputs,
        &profile,
        &input.reference,
        &assessment,
        at,
        |reference| resolver.resolve(reference),
        |contribution, require_current| {
            child(
                conn,
                work,
                actor,
                contribution,
                require_current,
                profile.max_records,
                policy,
            )
        },
    )?;
    if profile.independent_acceptance
        && !work
            .acceptance_requirements
            .as_ref()
            .is_some_and(|r| r.independent)
    {
        result.finding("independence_not_selected","unresolved",None,None,"The selected profile requires independent native acceptance; select that policy through the existing root authority");
    }
    let mut value = serde_json::to_value(result)?;
    value["context"] = json!(context::binding(work));
    value["profile"] = json!(profile_input.reference);
    value["assessment"] = json!(input.reference);
    value["submitter"] = work.output.as_ref().unwrap().producer.clone();
    Ok(Some(value))
}

pub(crate) fn read(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    work_id: &str,
) -> Result<Value, WorkError> {
    read_with_policy(conn, room, actor, work_id, None)
}

pub(crate) fn read_with_policy(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    work_id: &str,
    policy: Option<&crate::policy::Policy>,
) -> Result<Value, WorkError> {
    let tx = conn.transaction()?;
    let room_id = authorize_with_policy(&tx, room, actor, false, policy)?;
    let work = current(&tx, &room_id, work_id)?;
    let evaluation = evaluate(&tx, &work, actor, now(), policy)?;
    let acceptance_status = acceptance::status_with_policy(&tx, &work, policy)?;
    let mut rechecks = Vec::new();
    if let Some(requirements) = &work.acceptance_requirements {
        for required in &requirements.checks {
            let review = current(&tx, &room_id, &required.work_id)?;
            let reviewer = review.check.as_ref().map(|check| &check.reviewer);
            let replacement_required = review.state == "cancelled"
                || acceptance_status["obligations"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|obligation| {
                        obligation["work_id"] == review.work_id
                            && matches!(
                                obligation["status"].as_str(),
                                Some(
                                    "stale_context"
                                        | "stale_subject"
                                        | "assignment_changed"
                                        | "ineligible_reviewer"
                                )
                            )
                    });
            let action = match (replacement_required, review.state.as_str()) {
                (true, _) => None,
                (false, "done") => Some("continue_work"),
                (false, "open") if reviewer.is_some_and(|p| p.kind == "agent") => {
                    Some("claim_work")
                }
                (false, "open" | "claimed") => Some("answer_check"),
                _ => None,
            };
            let authority = if replacement_required || review.state == "done" {
                json!(requirements.authorities)
            } else {
                json!(reviewer.into_iter().collect::<Vec<_>>())
            };
            rechecks.push(
                json!({"work_id":review.work_id,"expected_version":review.version,
                "expected_generation":review.claim_generation,"action":action,
                "authority":authority,"state":review.state,
                "replacement_required":replacement_required}),
            );
        }
    }
    Ok(
        json!({"work_id":work.work_id,"room_id":room_id,"target_generation":work.target_generation,
        "context":context::binding(&work),"evaluation":evaluation,"native_rechecks":rechecks,
        "acceptance_status":acceptance_status,"effects":"none"}),
    )
}

pub(super) fn require_eligible(
    conn: &Connection,
    work: &Work,
    actor: Actor<'_>,
    at: i64,
    policy: Option<&crate::policy::Policy>,
) -> Result<(), WorkError> {
    if evaluate(conn, work, actor, at, policy)?
        .is_some_and(|evaluation| evaluation["eligible"] != true)
    {
        return Err(conflict(
            "selected criterion evaluation is unresolved or domain-invalid; read current applicability and required reviews before acceptance",
        ));
    }
    Ok(())
}
