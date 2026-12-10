//! Structured guest reports authenticate the participant, not the executable.
//! In particular, a guest report cannot become a trusted scheduling assertion.
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invocation {
    pub id: String,
    pub harness: String,
    pub prepared_at: i64,
    pub spawned_at: Option<i64>,
    pub startup_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub finish: Option<String>,
    pub exit_code: Option<i32>,
    pub exit_signal: Option<i32>,
}

impl Invocation {
    pub fn validate(&self) -> Result<(), &'static str> {
        let i = self;
        if i.id.len() != 43
            || !i.id.starts_with("invocation-")
            || !i.id[11..]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || !["codex", "pi", "claude"].contains(&i.harness.as_str())
            || i.prepared_at < 0
            || [i.spawned_at, i.startup_at, i.finished_at]
                .into_iter()
                .flatten()
                .any(|at| at < 0)
            || (i.startup_at.is_some() && i.spawned_at.is_none())
            || i.finished_at.is_some() != i.finish.is_some()
            || i.finish
                .as_deref()
                .is_some_and(|s| !["exit", "interrupted"].contains(&s))
        {
            return Err("invalid supervisor invocation");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Report {
    Invocation {
        invocation: Invocation,
        actions: Vec<Value>,
    },
    Capacity {
        action: Value,
        observed_at: i64,
        cursor: u64,
    },
}

impl Report {
    pub fn actions(&self) -> &[Value] {
        match self {
            Self::Invocation { actions, .. } => actions,
            Self::Capacity { action, .. } => std::slice::from_ref(action),
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        let invalid = || "invalid supervisor observation";
        if self.actions().is_empty() || self.actions().len() > 16 {
            return Err(invalid());
        }
        match self {
            Self::Invocation { invocation, .. } => invocation.validate()?,
            Self::Capacity { observed_at, .. } if *observed_at < 0 => return Err(invalid()),
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../component-tests/supervisor-report.rs"]
mod tests;
