//! Core managed policy-feed schemas, configuration parsing, snapshot loading,
//! and named-check feed capture retained in `safeyolo-proxy-runtime`. Feed
//! acquisition, refresh, CLI commands, and signal distribution live in
//! `safeyolo-jobs-signals`.

#[path = "policy_feeds/checks.rs"]
pub mod checks;
#[cfg(any(test, feature = "runtime-tests"))]
#[path = "policy_feeds/tests/shared.rs"]
pub mod test_support;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::Error;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Domains,
    Hosts,
    Wildcard,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Hostname,
    DomainSuffix,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Stale {
    Deny,
    Retain,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Metadata {
    #[default]
    None,
    Hagezi,
    Stevenblack,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub source: String,
    pub key: String,
}

fn signal_name(value: &str) -> Result<(), Error> {
    if value.is_empty()
        || matches!(value, "." | "..")
        || value.len() > 120
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(
            "signal names need 1..120 ASCII letters, digits, dots, underscores or hyphens".into(),
        );
    }
    Ok(())
}

impl Publication {
    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), Error> {
        signal_name(&self.source)?;
        signal_name(&self.key)
    }
}

// Do not derive Debug: endpoint paths and queries can contain provider keys.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub endpoint: String,
    /// The signal source owns acquisition; this host only activates snapshots.
    #[serde(default)]
    pub distributed: bool,
    #[serde(default)]
    pub publish: Option<Publication>,
    #[serde(default)]
    pub redirect_endpoints: Vec<String>,
    pub format: Format,
    pub scope: Scope,
    pub cadence_seconds: u64,
    pub max_age_seconds: u64,
    pub timeout_seconds: u64,
    pub max_bytes: u64,
    pub min_entries: usize,
    pub max_entries: usize,
    pub max_change_percent: u8,
    pub retry_seconds: u64,
    pub max_retry_seconds: u64,
    pub on_stale: Stale,
    // No first snapshot can represent an exclusion. The policy fails closed.
    pub on_unavailable: Unavailable,
    #[serde(default)]
    pub metadata: Metadata,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Unavailable {
    Deny,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)]
pub struct Configuration {
    pub sources: BTreeMap<String, Source>,
}

#[doc(hidden)]
pub fn source_name(name: &str) -> Result<(), Error> {
    if name.is_empty()
        || name.len() > 80
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        return Err(
            "source names require 1..80 ASCII letters, digits, underscores or hyphens".into(),
        );
    }
    Ok(())
}

#[doc(hidden)]
pub fn uri(endpoint: &str) -> Result<hyper::Uri, Error> {
    let uri: hyper::Uri = endpoint.parse().map_err(|_| "invalid feed endpoint")?;
    if !matches!(uri.scheme_str(), Some("https" | "http"))
        || uri.authority().is_none_or(|a| a.as_str().contains('@'))
        || endpoint.contains(['\r', '\n', '\0', '#'])
    {
        return Err(
            "feed endpoints require an absolute HTTP(S) URL without userinfo or fragment".into(),
        );
    }
    Ok(uri)
}

impl Source {
    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), Error> {
        uri(&self.endpoint)?;
        for endpoint in &self.redirect_endpoints {
            uri(endpoint)?;
        }
        if !matches!(
            (self.format, self.scope),
            (Format::Domains | Format::Hosts, Scope::Hostname)
                | (Format::Domains | Format::Wildcard, Scope::DomainSuffix)
        ) {
            return Err("feed format and match scope disagree".into());
        }
        if self.cadence_seconds == 0
            || self.max_age_seconds == 0
            || self.timeout_seconds == 0
            || std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(self.timeout_seconds))
                .is_none()
            || self.max_bytes == 0
            || self.max_bytes > (usize::MAX as u64).saturating_sub(65536) / 4
            || self.min_entries == 0
            || self.max_entries < self.min_entries
            || self.max_change_percent > 100
            || self.retry_seconds == 0
            || self.max_retry_seconds < self.retry_seconds
        {
            return Err("feed cadence, age, timeout, byte/entry and retry limits must be positive and consistent; max_change_percent must be 0..100".into());
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn identity(&self) -> String {
        digest(
            &serde_json::to_vec(
                &json!({"endpoint":self.endpoint, "redirect_endpoints":self.redirect_endpoints,
            "format":self.format, "scope":self.scope, "metadata":self.metadata}),
            )
            .expect("source is serializable"),
        )
    }

    #[doc(hidden)]
    pub fn adoption_identity(&self) -> String {
        digest(&serde_json::to_vec(self).expect("source is serializable"))
    }

    #[doc(hidden)]
    pub fn redacted_endpoint(&self) -> String {
        let uri = uri(&self.endpoint).expect("validated source endpoint");
        format!(
            "{}://{}/[redacted]",
            uri.scheme_str().unwrap(),
            uri.authority().unwrap()
        )
    }
}

#[doc(hidden)]
pub fn read_configuration(path: &Path) -> Result<Configuration, Error> {
    let source =
        Zeroizing::new(fs::read_to_string(path).map_err(|_| "cannot read feed configuration")?);
    // Parser diagnostics can contain secret-bearing source lines.
    parse_configuration(&source)
}

#[doc(hidden)]
pub fn parse_configuration(source: &str) -> Result<Configuration, Error> {
    let value = crate::policy::parse_toml_document(source)
        .map_err(|_| "invalid feed configuration TOML")?;
    let config: Configuration = serde_json::from_value(value).map_err(
        |_| "invalid feed configuration fields; see policy feeds --help and docs/policy-feeds.md",
    )?;
    for (name, source) in &config.sources {
        source_name(name)?;
        source.validate()?;
        if let Some(publication) = &source.publish {
            publication.validate()?;
        }
    }
    Ok(config)
}

#[doc(hidden)]
pub fn configuration(root: &Path) -> Result<Configuration, Error> {
    let path = root.join("policy-feeds.toml");
    if !path.try_exists()? {
        return Ok(Configuration {
            sources: BTreeMap::new(),
        });
    }
    read_configuration(&path)
}

#[doc(hidden)]
pub fn directory(root: &Path, name: &str) -> PathBuf {
    root.join("data/policy-feeds").join(name)
}

#[doc(hidden)]
pub fn snapshot_path(root: &Path, name: &str) -> Result<PathBuf, Error> {
    source_name(name)?;
    Ok(directory(root, name).join("accepted.json"))
}

#[doc(hidden)]
pub fn digest(bytes: &[u8]) -> String {
    crate::jobs::hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

#[doc(hidden)]
pub fn now() -> u64 {
    time::OffsetDateTime::now_utc().unix_timestamp().max(0) as u64
}

#[doc(hidden)]
pub fn atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), Error> {
    crate::guest_commands::write_json(path, &serde_json::to_value(value)?)
}

/// Resolve the adopted or bundled first-use source configuration digest without
/// reading feed status projections.
#[doc(hidden)]
pub fn first_use_configuration_digest(root: &Path, name: &str) -> Result<String, Error> {
    source_name(name)?;
    let example = match name {
        "hagezi" => Some(include_str!("../config/policy-feeds/hagezi.toml")),
        "stevenblack" => Some(include_str!("../config/policy-feeds/stevenblack.toml")),
        _ => None,
    };
    let bundled = example.map(parse_configuration).transpose()?;
    let current = configuration(root)?;
    let source = current
        .sources
        .get(name)
        .or_else(|| bundled.as_ref().and_then(|config| config.sources.get(name)))
        .ok_or("Configure the selected source with policy feeds configure FILE first.")?;
    Ok(source.adoption_identity())
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Snapshot<T = Vec<String>> {
    pub source: String,
    pub endpoint: String,
    pub format: Format,
    pub scope: Scope,
    pub version: String,
    pub source_sha256: String,
    pub acquired_at: u64,
    pub evidence_first_observed_at: u64,
    pub validated_at: u64,
    pub provider_observed_at: Option<u64>,
    pub provider_version: Option<String>,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub withdrawn: bool,
    pub entries: T,
    // Kept private on disk; never part of status or policy views.
    #[doc(hidden)]
    pub config_identity: String,
}

impl<T> Snapshot<T> {
    #[doc(hidden)]
    pub fn evidence_time(&self) -> u64 {
        self.provider_observed_at
            .unwrap_or(self.evidence_first_observed_at)
    }

    #[doc(hidden)]
    pub fn usable(&self, source: &Source, at: u64) -> bool {
        !self.withdrawn
            && self.expires_at.is_none_or(|expiry| at < expiry)
            && at >= self.evidence_time()
            && at.saturating_sub(self.evidence_time()) < source.max_age_seconds
    }

    #[doc(hidden)]
    pub fn status_with_count(&self, count: usize) -> Value {
        json!({"source":self.source, "endpoint":self.endpoint, "format":self.format,
            "scope":self.scope, "version":self.version, "source_sha256":self.source_sha256,
            "acquired_at":self.acquired_at, "validated_at":self.validated_at,
            "evidence_first_observed_at":self.evidence_first_observed_at,
            "provider_observed_at":self.provider_observed_at, "provider_version":self.provider_version,
            "expires_at":self.expires_at,"withdrawn":self.withdrawn,
            "entries":count})
    }
}

impl Snapshot {
    #[doc(hidden)]
    pub fn status(&self) -> Value {
        self.status_with_count(self.entries.len())
    }

    #[doc(hidden)]
    pub fn summary(&self) -> Snapshot<usize> {
        Snapshot {
            source: self.source.clone(),
            endpoint: self.endpoint.clone(),
            format: self.format,
            scope: self.scope,
            version: self.version.clone(),
            source_sha256: self.source_sha256.clone(),
            acquired_at: self.acquired_at,
            evidence_first_observed_at: self.evidence_first_observed_at,
            validated_at: self.validated_at,
            provider_observed_at: self.provider_observed_at,
            provider_version: self.provider_version.clone(),
            expires_at: self.expires_at,
            withdrawn: self.withdrawn,
            entries: self.entries.len(),
            config_identity: self.config_identity.clone(),
        }
    }
}

#[doc(hidden)]
pub fn snapshot(
    root: &Path,
    name: &str,
    source: &Source,
    filename: &str,
) -> Result<Option<Snapshot>, Error> {
    let path = directory(root, name).join(filename);
    let Some(value) =
        crate::guest_commands::read_state_bounded(&path, source.max_bytes * 4 + 65536)?
    else {
        return Ok(None);
    };
    let snapshot: Snapshot =
        serde_json::from_value(value).map_err(|_| "invalid accepted feed snapshot")?;
    if snapshot.config_identity != source.identity() {
        return Ok(None);
    }
    if snapshot.source != name || snapshot.entries.len() > source.max_entries {
        return Err("feed snapshot does not match its source".into());
    }
    Ok(Some(snapshot))
}

#[derive(Default, Deserialize, Serialize)]
#[doc(hidden)]
pub struct State {
    pub config_identity: String,
    pub attempt_pending: bool,
    pub next_refresh: u64,
    pub failures: u32,
    pub last_attempt: Option<u64>,
    pub last_success: Option<u64>,
    pub last_failure: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub cache_endpoint: Option<String>,
}

#[doc(hidden)]
pub fn state(root: &Path, name: &str, source: &Source) -> Result<State, Error> {
    let saved = crate::guest_commands::read_state(&directory(root, name).join("state.json"))?;
    let state: State = saved
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    Ok(if state.config_identity == source.adoption_identity() {
        state
    } else {
        State::default()
    })
}

/// A compiled policy owns entries and metadata from the same accepted file.
/// Availability is evaluated at request time, including across expiry deadlines.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[doc(hidden)]
pub struct List {
    pub name: String,
    pub source: Source,
    pub snapshot: Option<Snapshot>,
}

impl List {
    /// Canonicalize only known feed members before the existing rule matcher.
    /// DNS aliases must not evade a feed rule through a different wire spelling.
    pub(crate) fn canonical_member(&self, host: &str) -> Option<String> {
        let snapshot = self.snapshot.as_ref()?;
        let encoded = crate::host_names::encode_idna2003(host).ok()?;
        let canonical = encoded
            .strip_suffix('.')
            .unwrap_or(&encoded)
            .to_ascii_lowercase();
        let contains = |name: &str| {
            snapshot
                .entries
                .binary_search_by(|entry| entry.as_str().cmp(name))
                .is_ok()
        };
        let found = match snapshot.scope {
            Scope::Hostname => contains(&canonical),
            Scope::DomainSuffix => {
                let mut suffix = canonical.as_str();
                loop {
                    if contains(&format!("*.{suffix}")) {
                        break true;
                    }
                    match suffix.split_once('.') {
                        Some((_, rest)) => suffix = rest,
                        None => break false,
                    }
                }
            }
        };
        found.then_some(canonical)
    }

    pub(crate) fn unavailable(&self, now_ms: f64) -> bool {
        self.snapshot.as_ref().is_none_or(|snapshot| {
            matches!(self.source.on_stale, Stale::Deny)
                && !snapshot.usable(&self.source, (now_ms / 1000.).max(0.) as u64)
        })
    }

    pub(crate) fn status(&self, now_ms: f64) -> Value {
        let mut value = self
            .snapshot
            .as_ref()
            .map(Snapshot::status)
            .unwrap_or_else(|| json!({"source":self.name}));
        value["unavailable"] = json!(self.unavailable(now_ms));
        value["stale"] = json!(
            self.snapshot
                .as_ref()
                .map(|snapshot| !snapshot.usable(&self.source, (now_ms / 1000.).max(0.) as u64))
        );
        value["evidence_age_seconds"] = json!(self.snapshot.as_ref().map(|snapshot| {
            ((now_ms / 1000.).max(0.) as u64).saturating_sub(snapshot.evidence_time())
        }));
        value["on_stale"] = json!(self.source.on_stale);
        value["max_age_seconds"] = json!(self.source.max_age_seconds);
        value
    }
}

#[doc(hidden)]
pub fn load_list(root: &Path, name: &str) -> Result<List, Error> {
    source_name(name)?;
    let mut config = configuration(root)?;
    let source = config
        .sources
        .remove(name)
        .ok_or("policy references an unconfigured feed")?;
    let snapshot = snapshot(root, name, &source, "accepted.json")?;
    Ok(List {
        name: name.into(),
        source,
        snapshot,
    })
}
