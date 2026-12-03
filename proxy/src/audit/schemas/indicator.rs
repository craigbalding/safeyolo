use serde::{Deserialize, Serialize};
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceEvidence {
    pub request_id: String,
    pub connection_id: String,
    pub host: String,
    pub evidence_hash: String,
    pub matched_fingerprints: usize,
    pub source_fingerprints: usize,
}
