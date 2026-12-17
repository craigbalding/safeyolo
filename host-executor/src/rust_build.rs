//! A build receipt describes observed inputs and bytes. It does not certify
//! program behavior or prevent compilation through other worker entry points.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BuildArtifact {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    pub test: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BuildReceipt {
    pub key: String,
    pub source_sha256: String,
    pub inputs_sha256: String,
    pub cargo_arguments: Vec<String>,
    pub producer_job_id: String,
    pub artifacts: Vec<BuildArtifact>,
    pub reused: bool,
}
