//! Concrete automatic Coord requirements use the named-check result contract.
use super::*;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Boundary {
    AdmitIssue,
    VerifyOutput,
    PublishCheck,
    AfterComplete,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Input {
    GithubIssue,
    PublishedArtifact,
    PublishedWork,
    CompletedWork,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    Hold,
    Report,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Retry {
    Never,
    Idempotent,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Recovery {
    pub reconcilers: Vec<String>,
    pub retryers: Vec<String>,
    pub max_retries: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub name: String,
    pub room: String,
    pub factory: String,
    pub boundary: Boundary,
    pub job: String,
    pub input: Input,
    pub on_failure: Failure,
    pub require: Option<Condition>,
    pub repository: Option<String>,
    pub retry: Option<Retry>,
    pub recovery: Option<Recovery>,
}

impl Binding {
    pub(crate) fn effectful(&self, checks: &Checks) -> bool {
        if checks
            .checks
            .get(&self.job)
            .is_some_and(|c| c.publication.is_some())
        {
            return true;
        }
        checks
            .checks
            .get(&self.job)
            .is_some_and(|check| match &check.source {
                EvidenceSource::Job { effects, .. } => {
                    !matches!(effects, execution::Effects::Passive)
                }
                EvidenceSource::Service { operation, .. } => {
                    !matches!(operation.effects, execution::Effects::Passive)
                }
                _ => false,
            })
    }
}

pub(super) fn validate(checks: &Checks) -> Result<()> {
    let mut names = BTreeSet::new();
    for binding in &checks.work_bindings {
        if binding.name.is_empty()
            || binding.room.is_empty()
            || binding.factory.is_empty()
            || !names.insert(&binding.name)
        {
            return Err(invalid(
                "work bindings require distinct names, a room and a factory",
            ));
        }
        let check = checks
            .checks
            .get(&binding.job)
            .ok_or_else(|| invalid("work binding names an unknown adopted job"))?;
        let effects = match &check.source {
            EvidenceSource::Job { effects, .. } => effects,
            EvidenceSource::Service { operation, .. } => &operation.effects,
            _ => {
                return Err(invalid(
                    "automatic work bindings require an executable job or service",
                ));
            }
        };
        if check.subject != SubjectKind::Value {
            return Err(invalid("work binding jobs require a value subject"));
        }
        if let Some(recovery) = &binding.recovery
            && (recovery
                .reconcilers
                .iter()
                .chain(&recovery.retryers)
                .any(|id| id.is_empty() || id == "*")
                || (!recovery.retryers.is_empty()
                    && (binding.retry != Some(Retry::Idempotent) || recovery.max_retries == 0))
                || (recovery.retryers.is_empty() && recovery.max_retries != 0))
        {
            return Err(invalid(
                "recovery requires named agents and a positive bound for adopted idempotent retries",
            ));
        }
        let expected_input = match binding.boundary {
            Boundary::AdmitIssue => Input::GithubIssue,
            Boundary::VerifyOutput => Input::PublishedArtifact,
            Boundary::PublishCheck => Input::PublishedWork,
            Boundary::AfterComplete => Input::CompletedWork,
        };
        if binding.input != expected_input {
            return Err(invalid("unsupported work binding input mapping"));
        }
        if binding.boundary == Boundary::PublishCheck {
            if check.publication.is_none()
                || binding.on_failure != Failure::Hold
                || binding.retry != Some(Retry::Never)
                || binding.recovery.is_some()
                || !matches!(&binding.require, Some(Condition::Finding{check}) if *check==binding.job)
                || binding.repository.as_deref()
                    != check
                        .publication
                        .as_ref()
                        .map(|p| p.binding.repository.as_str())
            {
                return Err(invalid(
                    "publish_check requires an adopted publisher, its repository, positive finding, on_failure=hold and retry=never",
                ));
            }
            continue;
        }
        if check.publication.is_some() {
            return Err(invalid(
                "publisher jobs require the publish_check Work boundary",
            ));
        }
        if binding.boundary == Boundary::AfterComplete {
            if binding.require.is_some()
                || binding.repository.is_some()
                || binding.on_failure != Failure::Report
                || binding.retry != Some(Retry::Never)
                || binding.recovery.is_some()
            {
                return Err(invalid(
                    "after_complete is an action: require on_failure=report and retry=never; no predicate",
                ));
            }
            continue;
        }
        let effectful = !matches!(effects, execution::Effects::Passive);
        if binding.on_failure != Failure::Hold {
            return Err(invalid(
                "before and verification bindings require on_failure=hold",
            ));
        }
        if effectful {
            if binding.boundary != Boundary::AdmitIssue
                || binding.require.is_some()
                || binding.retry.is_none()
            {
                return Err(invalid(
                    "effectful prerequisites require admit_issue, no predicate and an explicit retry policy",
                ));
            }
        } else {
            if binding.retry.is_some() || binding.recovery.is_some() {
                return Err(invalid(
                    "passive bindings do not adopt action recovery or retry",
                ));
            }
            let condition = binding
                .require
                .as_ref()
                .ok_or_else(|| invalid("a required check must name its qualifying predicate"))?;
            checks.validate_condition(condition)?;
            let mut used = BTreeSet::new();
            condition.names(&mut used);
            if used != BTreeSet::from([binding.job.clone()]) {
                return Err(invalid(
                    "a work binding predicate must use only its adopted job",
                ));
            }
        }
        if binding.boundary == Boundary::AdmitIssue {
            let repository = binding
                .repository
                .as_deref()
                .ok_or_else(|| invalid("issue admission requires an explicit GitHub repository"))?;
            let url = format!("https://github.com/{repository}/issues/1");
            if check.inputs.get("repository").map(String::as_str) != Some(repository) {
                return Err(invalid(
                    "issue admission repository must match the adopted job's repository input",
                ));
            }
            crate::coord_rooms::work::github::Reference::parse(&url)
                .map_err(|_| invalid("invalid issue admission repository"))?;
        } else if binding.repository.is_some() {
            return Err(invalid(
                "repository selection is supported only for issue admission",
            ));
        }
    }
    Ok(())
}

impl Checks {
    /// The boundary supplies the subject. Callers cannot submit authoritative evidence.
    pub(crate) fn work_truth(
        &self,
        binding: &Binding,
        subject: &Subject,
        evidence: Evidence,
        at: u64,
    ) -> Truth {
        let Some(condition) = binding.require.as_ref() else {
            return Truth::Unavailable;
        };
        self.named_truth(&binding.job, condition, subject, evidence, at)
    }

    pub(crate) fn named_truth(
        &self,
        name: &str,
        condition: &Condition,
        subject: &Subject,
        mut evidence: Evidence,
        at: u64,
    ) -> Truth {
        let mut names = BTreeSet::new();
        condition.names(&mut names);
        if names != BTreeSet::from([name.to_owned()]) || self.validate_condition(condition).is_err()
        {
            return Truth::Unavailable;
        }
        let Some(check) = self.checks.get(name) else {
            return Truth::Unavailable;
        };
        if evidence.subject.as_ref() != Some(subject)
            || evidence.input_digest.as_ref() != check.input_digest(subject).ok().as_ref()
        {
            return Truth::Unavailable;
        }
        validate_evidence(check, &mut evidence, at);
        condition_truth(
            condition,
            &BTreeMap::from([(name.to_owned(), evidence)]),
            at,
        )
    }
}

impl Policy {
    /// Full adopted authority identity, separate from the legacy summary hash.
    pub(crate) fn work_authority_digest(&self) -> String {
        #[derive(Serialize)]
        struct Authority<'a> {
            authored: Option<&'a Value>,
            checks: &'a Checks,
        }
        let authority = Authority {
            authored: self.native.as_ref().map(|n| &n.authored),
            checks: self.named_checks(),
        };
        let bytes = zeroize::Zeroizing::new(
            serde_json::to_vec(&authority).expect("adopted work authority JSON"),
        );
        content_digest(&bytes)
    }

    pub(crate) fn work_service_definitions_digest(&self) -> String {
        let registry = self.gateway().and_then(|g| g.registry());
        let definitions: BTreeMap<&str, &Value> = registry
            .as_ref()
            .map(|r| {
                r.services
                    .iter()
                    .map(|(name, definition)| (name.as_str(), &definition.raw))
                    .collect()
            })
            .unwrap_or_default();
        let bytes = zeroize::Zeroizing::new(
            serde_json::to_vec(&definitions).expect("work service definitions JSON"),
        );
        content_digest(&bytes)
    }
}
