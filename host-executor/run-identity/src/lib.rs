//! Shared agent run identity for host execution and audit records.

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AgentRun {
    pub agent: String,
    pub agent_id: String,
    pub run_id: String,
}

/// The embedding host supplies current-run observations from its existing owner.
pub trait AgentRunPolicy {
    fn run_is_current(&self, run: &AgentRun) -> bool;
}

impl<T: AgentRunPolicy> AgentRunPolicy for std::sync::Arc<T> {
    fn run_is_current(&self, run: &AgentRun) -> bool {
        self.as_ref().run_is_current(run)
    }
}

impl AgentRun {
    pub fn current(&self, policy: &impl AgentRunPolicy) -> bool {
        policy.run_is_current(self)
    }
}
