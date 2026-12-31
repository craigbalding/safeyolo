mod grants;
pub use grants::{extend_policy_grant, policy_grants};

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct ExpiringAccess {
    pub id: String,
    pub revision: u64,
    pub kind: String,
    pub agent: String,
    pub expires_at: Option<i64>,
    pub end_condition: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    pub max_add_seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct Extension {
    pub previous: ExpiringAccess,
    pub current: ExpiringAccess,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extend {
    pub id: String,
    pub revision: u64,
    pub add_seconds: u32,
    pub mattermost_operator: Option<String>,
}

/// Translate a monotonic remaining lifetime into whole Unix seconds for display.
/// Owners still compare their own deadlines when applying an extension.
pub fn display_expiry(wall_now: i64, remaining: f64) -> Option<i64> {
    (remaining > 0. && remaining < i64::MAX as f64)
        .then(|| wall_now.checked_add(remaining.ceil() as i64))
        .flatten()
}

pub fn expiry_revision(grant: &impl Serialize) -> u64 {
    let digest = crate::approvals::pending::digest(&serde_json::json!(grant));
    u64::from_str_radix(&digest[..16], 16).expect("grant digest is hexadecimal")
}

pub fn deadline_after(
    expires_at: time::OffsetDateTime,
    add_seconds: u32,
) -> crate::approvals::Result<time::OffsetDateTime> {
    expires_at
        .checked_add(time::Duration::seconds(i64::from(add_seconds)))
        .ok_or_else(|| {
            crate::approvals::invalid("The extended expiry is outside the supported time range.")
        })
}
