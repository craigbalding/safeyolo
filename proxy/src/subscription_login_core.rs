//! Core Codex subscription expiry claim decoder retained in
//! `safeyolo-proxy-runtime` for `oauth`. Local login inspection and import live
//! in `safeyolo-host-lifecycle`.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zeroize::Zeroizing;

use crate::{Error, credentials::wipe_json};

pub use crate::credentials::SubscriptionClient as Client;

pub fn expiry(timestamp: i64) -> Result<String, Error> {
    OffsetDateTime::from_unix_timestamp(timestamp)
        .map_err(|_| "subscription login expiry is outside the supported range")?
        .format(&Rfc3339)
        .map_err(|_| "subscription login expiry is invalid".into())
}

pub fn codex_access_expiry(access: &str) -> Result<String, Error> {
    // The host selected this login. Decode the issuer's expiry for scheduling;
    // decoding a claim is not credential or service authorization.
    let payload = access
        .split('.')
        .nth(1)
        .ok_or("Codex subscription access token has no expiry payload")?;
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(payload.trim_end_matches('='))
            .map_err(|_| "Codex subscription access token payload is invalid")?,
    );
    let mut claims: Value = serde_json::from_slice(&decoded)
        .map_err(|_| "Codex subscription access token payload is invalid")?;
    let expires = claims["exp"]
        .as_i64()
        .ok_or_else(|| Error::from("Codex subscription access token has no valid expiry"))
        .and_then(expiry);
    wipe_json(&mut claims);
    expires
}
