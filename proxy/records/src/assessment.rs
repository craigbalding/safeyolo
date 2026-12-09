//! Selected structural rules. Domain assertions and reported judgments remain
//! attributable inputs; these validators never grant execution or acceptance.
use super::*;

pub const PROFILE: &str = "safeyolo.criterion-profile/v1";
pub const ASSESSMENT: &str = "safeyolo.work-assessment/v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Met,
    NotMet,
    Unverified,
    NotApplicable,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub rule: String,
    pub accepted: Vec<Disposition>,
    #[serde(default)]
    pub require_support: bool,
    pub not_applicable: Option<String>,
    #[serde(default)]
    pub contributions: Vec<String>,
    #[serde(default)]
    pub dimensions: BTreeMap<String, Value>,
    #[serde(default)]
    pub disjoint: bool,
    #[serde(default)]
    pub current_contributions: bool,
}

fn default_limit() -> usize {
    50
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub rules: BTreeMap<String, Rule>,
    #[serde(default)]
    pub premises: Vec<RecordLink>,
    #[serde(default)]
    pub require_consequences: bool,
    #[serde(default)]
    pub require_resolution: bool,
    #[serde(default)]
    pub require_proceed_decision: bool,
    #[serde(default)]
    pub independent_acceptance: bool,
    #[serde(default = "default_limit")]
    pub max_records: usize,
    #[serde(default = "default_limit")]
    pub max_contributions: usize,
    pub max_repairs: Option<u32>,
    pub deadline_ms: Option<i64>,
}
impl Profile {
    pub fn validate(&self, criteria: &[String]) -> Result<(), Error> {
        if self.rules.keys().collect::<BTreeSet<_>>() != criteria.iter().collect::<BTreeSet<_>>() {
            return Err(invalid(
                "selected profile rules must account for exactly the selected criterion IDs",
            ));
        }
        if !(1..=MAX_PAGE).contains(&self.max_records)
            || !(1..=MAX_PAGE).contains(&self.max_contributions)
        {
            return Err(invalid(
                "selected record and contribution limits must be 1..200",
            ));
        }
        for rule in self.rules.values() {
            if rule.rule.trim().is_empty()
                || rule.accepted.is_empty()
                || rule
                    .not_applicable
                    .as_ref()
                    .is_some_and(|s| s.trim().is_empty())
                || rule.contributions.iter().any(|s| s.trim().is_empty())
                || rule.contributions.iter().collect::<BTreeSet<_>>().len()
                    != rule.contributions.len()
            {
                return Err(invalid(
                    "criterion rules require a name, accepted dispositions and distinct nonempty contribution IDs",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CriterionResult {
    pub id: String,
    pub disposition: Disposition,
    pub rule: String,
    pub rationale: String,
    #[serde(default)]
    pub support: Vec<RecordLink>,
    #[serde(default)]
    pub challenges: Vec<RecordLink>,
    #[serde(default)]
    pub missing: Vec<String>,
    pub reported_author: Option<Value>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExactOutput {
    pub room_id: String,
    pub work_id: String,
    pub target_generation: i64,
    pub target_ref: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contribution {
    pub id: String,
    pub criterion: String,
    pub output: ExactOutput,
    pub rationale: String,
    #[serde(default)]
    pub dimensions: BTreeMap<String, Value>,
    #[serde(default)]
    pub portions: Vec<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Review {
    /// complete, unresolved, blocked or escalated: a reported review outcome.
    pub disposition: String,
    pub repairs_attempted: u32,
    pub budget_exhausted: bool,
    pub required_repairs: Vec<String>,
    pub suggestions: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assessment {
    pub context: RecordRef,
    pub profile: RecordRef,
    pub criteria: Vec<CriterionResult>,
    #[serde(default)]
    pub contributions: Vec<Contribution>,
    pub review: Review,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UseMode {
    #[default]
    Historical,
    Current,
    FreshnessBound,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub reference: RecordLink,
    /// RFC 6901 pointer, or the empty pointer for the whole record.
    #[serde(default)]
    pub part: String,
    #[serde(default)]
    pub mode: UseMode,
    pub expires_at_ms: Option<i64>,
    /// An exact revision explicitly selected in the Work context inputs.
    pub selection: Option<RecordLink>,
}
pub fn use_relation(part: &str) -> String {
    format!("uses:{part}")
}
pub fn parts_overlap(a: &str, b: &str) -> bool {
    a == b
        || a.is_empty()
        || b.is_empty()
        || a.strip_prefix(b).is_some_and(|tail| tail.starts_with('/'))
        || b.strip_prefix(a).is_some_and(|tail| tail.starts_with('/'))
}

/// A resolver returns only data available to its current authenticated caller.
#[derive(Clone)]
pub struct Resolved {
    pub record_type: String,
    pub data: Value,
    pub reference_index_complete: bool,
    pub edges: Vec<Edge>,
    pub submitters: Vec<Principal>,
    pub superseded: bool,
}

#[derive(Serialize)]
pub struct Finding {
    pub code: String,
    pub state: String,
    pub criterion: Option<String>,
    pub reference: Option<RecordRef>,
    pub detail: String,
}
#[derive(Serialize)]
pub struct Evaluation {
    pub schema: &'static str,
    pub accounted: bool,
    pub missing_criteria: Vec<String>,
    pub criteria: Vec<CriterionResult>,
    pub premises: Vec<Value>,
    pub child_outputs: Vec<Value>,
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    pub eligible: bool,
    pub applicability: String,
    pub source_update_coverage: &'static str,
    pub evaluated_at: i64,
}
impl Evaluation {
    pub fn finding(
        &mut self,
        code: &str,
        state: &str,
        criterion: Option<&str>,
        reference: Option<RecordRef>,
        detail: &str,
    ) {
        // A selected bounded set cannot create an unbounded diagnostic response.
        if self.findings.len() < MAX_PAGE {
            self.findings.push(Finding {
                code: code.into(),
                state: state.into(),
                criterion: criterion.map(str::to_owned),
                reference,
                detail: detail.into(),
            });
        } else {
            self.findings_truncated = true;
        }
        match state {
            "domain_invalid" => {
                self.eligible = false;
                self.applicability = state.into();
            }
            "unresolved" => {
                self.eligible = false;
                if self.applicability != "domain_invalid" {
                    self.applicability = "unknown".into();
                }
            }
            "potentially_affected" if self.applicability == "current" => {
                self.applicability = state.into()
            }
            _ => {}
        }
    }
}

/// Intrinsic reference positions for the supported U3 schemas. Reuse the U2 index.
pub(super) fn links(record: &Record) -> Result<Option<Vec<TypedLink>>, Error> {
    let mut links = Vec::new();
    match record.record_type.as_str() {
        PROFILE => {
            let profile: Profile = serde_json::from_str(record.data.get())?;
            links.extend(profile.premises.into_iter().map(|target| TypedLink {
                relation: "premise".into(),
                target,
            }));
        }
        ASSESSMENT => {
            let assessment: Assessment = serde_json::from_str(record.data.get())?;
            links.push(TypedLink {
                relation: "context".into(),
                target: RecordLink::Exact(assessment.context),
            });
            links.push(TypedLink {
                relation: "profile".into(),
                target: RecordLink::Exact(assessment.profile),
            });
            for row in assessment.criteria {
                links.extend(row.support.into_iter().map(|target| TypedLink {
                    relation: "supports".into(),
                    target,
                }));
                links.extend(row.challenges.into_iter().map(|target| TypedLink {
                    relation: "challenges".into(),
                    target,
                }));
            }
        }
        _ => return Ok(None),
    }
    Ok(Some(links))
}

struct Walk<'a, F> {
    profile: &'a Profile,
    inputs: &'a [RecordRef],
    resolve: F,
    visited: BTreeSet<RecordRef>,
    active: BTreeSet<RecordRef>,
}
impl<F: FnMut(&RecordRef) -> Result<Option<Resolved>, Error>> Walk<'_, F> {
    fn record(&mut self, reference: RecordRef, result: &mut Evaluation) -> Result<(), Error> {
        if self.active.contains(&reference) {
            result.finding(
                "circular_basis",
                "unresolved",
                None,
                Some(reference),
                "A justification depends on itself; a link does not establish support",
            );
            return Ok(());
        }
        if !self.visited.insert(reference.clone()) {
            return Ok(());
        }
        if self.visited.len() > self.profile.max_records {
            result.finding(
                "record_budget_exhausted",
                "unresolved",
                None,
                None,
                "Selected record budget exhausted; evaluation remains unresolved",
            );
            return Ok(());
        }
        let Some(record) = (self.resolve)(&reference)? else {
            result.finding(
                "unavailable_basis",
                "unresolved",
                None,
                Some(reference),
                "Supporting or challenging record is missing or unavailable to this caller",
            );
            return Ok(());
        };
        if !record.reference_index_complete {
            result.finding(
                "incomplete_reference_schema",
                "unresolved",
                None,
                Some(reference.clone()),
                "Reference coverage for this record type is unknown",
            );
        }
        if !SHARED_TYPES.contains(&record.record_type.as_str()) {
            self.active.insert(reference.clone());
            for edge in record.edges {
                // Reverse uses and supersession preserve history; neither is
                // a required justification for this exact domain record.
                if !matches!(edge.relation.as_str(), "used_by" | "supersedes") {
                    self.record(edge.target, result)?;
                }
            }
            self.active.remove(&reference);
            return Ok(());
        }
        let statement: Statement = serde_json::from_value(record.data)?;
        let excerpt = |text: Option<&str>| text.map(|s| s.chars().take(512).collect::<String>());
        result.premises.push(json!({"reference":reference,"basis_kind":statement.basis_kind,
            "material":statement.material,"text_excerpt":excerpt(Some(&statement.text)),
            "consequences_excerpt":excerpt(statement.consequences.as_deref()),"resolution_condition_excerpt":excerpt(statement.resolution_condition.as_deref()),
            "proceed_decision":statement.proceed_decision,"resolution":statement.resolution,
            "submitters":record.submitters}));
        self.active.insert(reference.clone());
        if statement.material {
            if self.profile.require_consequences
                && statement
                    .consequences
                    .as_ref()
                    .is_none_or(|s| s.trim().is_empty())
            {
                result.finding(
                    "missing_consequences",
                    "unresolved",
                    None,
                    Some(reference.clone()),
                    "Material premise or question requires its consequences",
                );
            }
            if self.profile.require_resolution
                && statement
                    .resolution_condition
                    .as_ref()
                    .is_none_or(|s| s.trim().is_empty())
            {
                result.finding(
                    "missing_resolution_condition",
                    "unresolved",
                    None,
                    Some(reference.clone()),
                    "Material premise or question requires a resolution condition",
                );
            }
            if self.profile.require_proceed_decision && statement.proceed_decision.is_none() {
                result.finding(
                    "missing_proceed_decision",
                    "unresolved",
                    None,
                    Some(reference.clone()),
                    "The selected contract requires an attributable decision to proceed",
                );
            }
        }
        // A reliance decision never changes basis_kind or resolves a question.
        if let Some(decision) = &statement.proceed_decision {
            let decision = decision.resolve(&reference.owner, &reference.set);
            match (self.resolve)(&decision)? {
                Some(record)
                    if record.record_type == "safeyolo.decision/v1"
                        && !record.submitters.is_empty() => {}
                _ => result.finding(
                    "unattributed_proceed_decision",
                    "unresolved",
                    None,
                    Some(decision.clone()),
                    "Proceed decisions need a decision record with attributable submission",
                ),
            }
            self.record(decision, result)?;
        }
        for link in statement.basis.iter().chain(statement.resolution.iter()) {
            self.record(link.resolve(&reference.owner, &reference.set), result)?;
        }
        for dependency in statement.dependencies {
            let target = dependency
                .reference
                .resolve(&reference.owner, &reference.set);
            if (self.resolve)(&target)?.is_some_and(|r| r.data.pointer(&dependency.part).is_none())
            {
                result.finding(
                    "missing_source_part",
                    "unresolved",
                    None,
                    Some(target.clone()),
                    "The declared source part is absent",
                );
            }
            if dependency.mode != UseMode::Historical {
                if let Some(selection) = dependency.selection {
                    let selection = selection.resolve(&reference.owner, &reference.set);
                    if !self.inputs.contains(&selection) {
                        result.finding(
                            "unselected_revision",
                            "unresolved",
                            None,
                            Some(target.clone()),
                            "Current-revision rule does not name an authorized selected input",
                        );
                    } else if selection != target {
                        result.finding(
                            "selected_revision_changed",
                            "domain_invalid",
                            None,
                            Some(target.clone()),
                            "The selected current premise uses a different exact revision",
                        );
                    }
                } else {
                    result.finding(
                        "current_selection_unknown",
                        "unresolved",
                        None,
                        Some(target.clone()),
                        "No authoritative current-selection input was supplied",
                    );
                }
                if (self.resolve)(&target)?.is_some_and(|record| record.superseded) {
                    result.finding("potentially_superseded", "potentially_affected", None, Some(target.clone()), "An authorized retained revision supersedes this input; domain judgment is still required");
                }
            }
            if dependency.mode == UseMode::FreshnessBound {
                match dependency.expires_at_ms {
                    Some(expiry) if expiry <= result.evaluated_at => result.finding(
                        "expired_basis",
                        "domain_invalid",
                        None,
                        Some(target.clone()),
                        "The declared freshness window has expired",
                    ),
                    None => result.finding(
                        "freshness_unknown",
                        "unresolved",
                        None,
                        Some(target.clone()),
                        "A freshness-bound use requires an explicit expiry",
                    ),
                    _ => {}
                }
            }
            self.record(target, result)?;
        }
        self.active.remove(&reference);
        Ok(())
    }
}

fn contribution_cycle(
    id: &str,
    contributions: &BTreeMap<&str, &Contribution>,
    active: &mut BTreeSet<String>,
    done: &mut BTreeSet<String>,
) -> bool {
    if active.contains(id) {
        return true;
    }
    if !done.insert(id.into()) {
        return false;
    }
    active.insert(id.into());
    let cycle = contributions.get(id).is_some_and(|c| {
        c.depends_on
            .iter()
            .any(|next| contribution_cycle(next, contributions, active, done))
    });
    active.remove(id);
    cycle
}

/// Callback checks exact child identity through the Work owner, never a record claim.
#[allow(clippy::too_many_arguments)]
pub fn evaluate<F, C>(
    context: &RecordRef,
    profile_ref: &RecordRef,
    criteria: &[String],
    inputs: &[RecordRef],
    profile: &Profile,
    assessment_ref: &RecordRef,
    assessment: &Assessment,
    at: i64,
    resolve: F,
    mut child: C,
) -> Result<Evaluation, Error>
where
    F: FnMut(&RecordRef) -> Result<Option<Resolved>, Error>,
    C: FnMut(&Contribution, bool) -> Result<&'static str, Error>,
{
    profile.validate(criteria)?;
    let ids: BTreeSet<_> = assessment
        .criteria
        .iter()
        .map(|row| row.id.clone())
        .collect();
    let missing: Vec<_> = criteria
        .iter()
        .filter(|id| !ids.contains(*id))
        .cloned()
        .collect();
    let mut result = Evaluation {
        schema: "safeyolo.criterion-evaluation/v1",
        accounted: missing.is_empty(),
        missing_criteria: missing,
        criteria: assessment.criteria.clone(),
        premises: Vec::new(),
        child_outputs: Vec::new(),
        findings: Vec::new(),
        findings_truncated: false,
        eligible: true,
        applicability: "current".into(),
        source_update_coverage: "unknown",
        evaluated_at: at,
    };
    if !result.accounted {
        result.finding(
            "omitted_criteria",
            "unresolved",
            None,
            None,
            "Every selected criterion needs an explicit disposition",
        );
    }
    if &assessment.context != context || &assessment.profile != profile_ref {
        result.finding(
            "selected_contract_mismatch",
            "domain_invalid",
            None,
            None,
            "Assessment must use the exact authorized context and profile",
        );
    }
    if ids.len() != assessment.criteria.len()
        || ids.iter().any(|id| !profile.rules.contains_key(id))
    {
        result.finding(
            "invalid_criterion_rows",
            "domain_invalid",
            None,
            None,
            "Assessment rows must have distinct selected criterion IDs",
        );
        result.accounted = false;
    }
    let mut roots = profile
        .premises
        .iter()
        .map(|link| link.resolve(&profile_ref.owner, &profile_ref.set))
        .collect::<Vec<_>>();
    for row in &assessment.criteria {
        let Some(rule) = profile.rules.get(&row.id) else {
            continue;
        };
        if row.rule != rule.rule || row.rationale.trim().is_empty() {
            result.finding(
                "missing_rule_or_rationale",
                "unresolved",
                Some(&row.id),
                None,
                "Each disposition requires its selected rule and a rationale",
            );
        }
        if !rule.accepted.contains(&row.disposition) {
            result.finding(
                "unsuccessful_criterion",
                "domain_invalid",
                Some(&row.id),
                None,
                "The domain disposition is outside this criterion's selected delivery rule",
            );
        }
        if row.disposition == Disposition::NotApplicable && rule.not_applicable.is_none() {
            result.finding(
                "unsupported_not_applicable",
                "unresolved",
                Some(&row.id),
                None,
                "N/A requires an explicit exclusion rule in the authorized profile",
            );
        }
        if rule.require_support && (row.support.is_empty() || !row.missing.is_empty()) {
            result.finding(
                "missing_required_support",
                "unresolved",
                Some(&row.id),
                None,
                "Required support is absent or reported inadequate",
            );
        }
        roots.extend(
            row.support
                .iter()
                .chain(&row.challenges)
                .map(|link| link.resolve(&assessment_ref.owner, &assessment_ref.set)),
        );
    }
    if assessment.contributions.len() > profile.max_contributions {
        result.finding(
            "contribution_budget_exhausted",
            "unresolved",
            None,
            None,
            "Selected contribution budget exhausted; no acceptance is inferred",
        );
    } else {
        let contributions: BTreeMap<_, _> = assessment
            .contributions
            .iter()
            .map(|c| (c.id.as_str(), c))
            .collect();
        if contributions.len() != assessment.contributions.len() {
            result.finding(
                "duplicate_contribution",
                "unresolved",
                None,
                None,
                "Contribution identities must be distinct",
            );
        }
        let mut portions = BTreeSet::new();
        for contribution in &assessment.contributions {
            let Some(rule) = profile.rules.get(&contribution.criterion) else {
                result.finding(
                    "unselected_contribution",
                    "unresolved",
                    None,
                    None,
                    "Contribution does not address a selected criterion",
                );
                continue;
            };
            if contribution.id.trim().is_empty() || contribution.rationale.trim().is_empty() {
                result.finding(
                    "missing_relevance",
                    "unresolved",
                    Some(&contribution.criterion),
                    None,
                    "A child output needs an identity and aggregate relevance rationale",
                );
            }
            if rule
                .dimensions
                .iter()
                .any(|(key, value)| contribution.dimensions.get(key) != Some(value))
            {
                result.finding(
                    "incompatible_contribution",
                    "domain_invalid",
                    Some(&contribution.criterion),
                    None,
                    "Child subject, scope or window differs from the selected dimensions",
                );
            }
            if rule.disjoint
                && (contribution.portions.is_empty()
                    || contribution.portions.iter().any(|part| {
                        part.trim().is_empty()
                            || !portions.insert((contribution.criterion.clone(), part.clone()))
                    }))
            {
                result.finding(
                    "overlapping_contribution",
                    "unresolved",
                    Some(&contribution.criterion),
                    None,
                    "Disjoint contributions require distinct nonempty portions",
                );
            }
            if contribution
                .depends_on
                .iter()
                .any(|id| !contributions.contains_key(id.as_str()))
            {
                result.finding(
                    "missing_contribution_dependency",
                    "unresolved",
                    Some(&contribution.criterion),
                    None,
                    "A declared contribution dependency is unavailable",
                );
            }
            let state = child(contribution, rule.current_contributions)?;
            result.child_outputs.push(json!({"id":contribution.id,"criterion":contribution.criterion,"output":contribution.output,"state":state,"current_required":rule.current_contributions}));
            if !["current", "historical"].contains(&state) {
                result.finding(
                    "child_output_unavailable",
                    "unresolved",
                    Some(&contribution.criterion),
                    None,
                    state,
                );
            }
        }
        for (criterion, rule) in &profile.rules {
            for required in &rule.contributions {
                if contributions
                    .get(required.as_str())
                    .is_none_or(|c| &c.criterion != criterion)
                {
                    result.finding(
                        "missing_contribution",
                        "unresolved",
                        Some(criterion),
                        None,
                        "A selected exact child contribution is absent",
                    );
                }
            }
        }
        if contributions.keys().any(|id| {
            contribution_cycle(
                id,
                &contributions,
                &mut BTreeSet::new(),
                &mut BTreeSet::new(),
            )
        }) {
            result.finding(
                "circular_contribution",
                "unresolved",
                None,
                None,
                "Contributions circularly justify each other",
            );
        }
    }
    let review = &assessment.review;
    if !["complete", "unresolved", "blocked", "escalated"].contains(&review.disposition.as_str()) {
        return Err(invalid(
            "review disposition must be complete, unresolved, blocked or escalated",
        ));
    }
    if review.disposition != "complete"
        || !review.required_repairs.is_empty()
        || review.budget_exhausted
        || profile
            .max_repairs
            .is_some_and(|max| review.repairs_attempted > max)
        || profile.deadline_ms.is_some_and(|deadline| at >= deadline)
    {
        result.finding("review_unresolved", "unresolved", None, None, "Required repairs, a reported unresolved review or exhausted selected budget remain; suggestions alone do not block");
    }
    let mut walk = Walk {
        profile,
        inputs,
        resolve,
        visited: BTreeSet::new(),
        active: BTreeSet::new(),
    };
    for root in roots {
        walk.record(root, &mut result)?;
    }
    Ok(result)
}
