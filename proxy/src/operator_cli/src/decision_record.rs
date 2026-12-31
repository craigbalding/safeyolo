//! Pure serializable security-decision records shared between the runtime
//! composition evaluator, operator CLI renderers, and Commander.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MODEL_VERSION: &str = "safeyolo.decision-record/v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DecisionStatus {
    Pending,
    Challenged,
    Approved,
    Rejected,
    Expired { ended_at: String },
    Superseded,
    Stale { reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalRef {
    pub name: String,
    pub agent_id: String,
    pub instance_id: String,
    /// `None` for the local instance; `Some(label)` for remote instances.
    /// Remote principals must render as `name@label`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_label: Option<String>,
}

impl PrincipalRef {
    pub fn local(
        name: impl Into<String>,
        agent_id: impl Into<String>,
        instance_id: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            agent_id: agent_id.into(),
            instance_id: instance_id.into(),
            instance_label: None,
        }
    }

    pub fn remote(
        name: impl Into<String>,
        agent_id: impl Into<String>,
        instance_id: impl Into<String>,
        instance_label: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            agent_id: agent_id.into(),
            instance_id: instance_id.into(),
            instance_label: Some(instance_label.into()),
        }
    }

    pub fn display_name(&self) -> String {
        match &self.instance_label {
            Some(label) if !label.is_empty() => format!("{}@{label}", self.name),
            _ => self.name.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DecisionSubject {
    SingleGrant {
        actor: PrincipalRef,
        target_label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_principal: Option<PrincipalRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential: Option<String>,
        duration: String,
    },
    MultiParticipant {
        room: String,
        participants: Vec<PrincipalRef>,
        duration: String,
    },
    PolicyDiff {
        changed_sections: Vec<String>,
        exact_diff_available: bool,
    },
    DiagnosticDisclosure {
        reader: PrincipalRef,
        subjects: Vec<PrincipalRef>,
        history_range: String,
        duration: String,
        narrowable: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposedConsequence {
    pub headline: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityConflict {
    pub controller: PrincipalRef,
    pub reviewer: PrincipalRef,
    pub beneficiary: PrincipalRef,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reviewer_chain: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub beneficiary_chain: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapKind {
    BudgetReached,
    OwnerUnavailable,
    UnverifiedMountPath,
    UnmodeledRoute,
    RemoteMountsUnavailable,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssessmentGap {
    pub kind: GapKind,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionOption {
    pub id: String,
    pub key: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_scope_note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntrustedContext {
    pub speaker: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerCoverageRow {
    pub owner_label: String,
    pub instance_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at_rfc3339: Option<String>,
    pub all_agents: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSection {
    pub heading: String,
    pub lines: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_display: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    pub before_summary: String,
    pub after_summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after_lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_chains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unchanged_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owner_coverage: Vec<OwnerCoverageRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_sections: Vec<EvidenceSection>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub decision_id: String,
    pub model_version: String,
    pub evaluated_at_rfc3339: String,
    pub status: DecisionStatus,
    pub title: String,
    pub subject: DecisionSubject,
    pub allows: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consequences: Vec<ComposedConsequence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<AuthorityConflict>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<AssessmentGap>,
    /// `false` if any traversal or projection budget was reached or coverage was
    /// incomplete; renderers must not claim "Reviewer conflicts: None" when `false`.
    pub analysis_complete: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<DecisionOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untrusted_context: Option<UntrustedContext>,
    #[serde(default)]
    pub acknowledgment: Value,
    pub evidence: DecisionEvidence,
}
