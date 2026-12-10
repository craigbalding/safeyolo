//! Canonical participant delivery payload; receiving it grants no authority.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub key: String,
    pub kind: String,
    pub work_id: String,
    pub work_version: i64,
    pub claim_generation: i64,
    pub target_generation: i64,
    pub requires_action: bool,
}
