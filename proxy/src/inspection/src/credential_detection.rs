//! Credential rule compilation and secret-header detection. Classification
//! returns evidence; policy, budgets, approval and subscription authority remain
//! with the proxy. Raw detections retain the existing explicit Secret owner.
use crate::{PatternIssue, compile_python_pattern, secret::Secret, text::python_whitespace};
use base64::{
    Engine, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use fancy_regex::Regex;
use ring::hmac;
use serde::Serialize;
use serde_json::Value;
use std::{collections::HashMap, fmt};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    InvalidConfig,
    InvalidEvent,
    InvalidHeaderEncoding,
    RegexCompatibility,
    RegexRuntime,
    EntropyRuntime,
    State,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidConfig => "invalid credential detection configuration",
            Self::InvalidEvent => "invalid credential policy event",
            Self::InvalidHeaderEncoding => "security header name encoding is unsupported",
            Self::RegexCompatibility => "credential pattern requires Python regex compatibility",
            Self::RegexRuntime => "credential pattern evaluation failed",
            Self::EntropyRuntime => "credential entropy evaluation failed",
            Self::State => "credential guard state unavailable",
        })
    }
}
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;

/// Values are borrowed only during inspection. This type deliberately has no
/// Debug or Serialize implementation, even when the caller owns secret strings.
///
/// ```compile_fail
/// use safeyolo_inspection::credential_detection::Header;
/// fn debug(header: &Header<'_>) { let _ = format!("{header:?}"); }
/// ```
/// ```compile_fail
/// use safeyolo_inspection::credential_detection::Header;
/// fn serialize(header: &Header<'_>) { let _ = serde_json::to_string(header); }
/// ```
pub struct Header<'a> {
    pub name: &'a str,
    pub value: &'a Secret,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Finding {
    pub rule: String,
    /// None when the PDP is unconfigured: the second classifier did not run.
    pub credential_type: Option<String>,
    pub header: String,
    pub fingerprint: String,
    pub confidence: &'static str,
    pub tier: u8,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct LoadReport {
    pub rules_count: usize,
    pub invalid_patterns: usize,
    pub invalid_rules: usize,
}

struct Rule {
    name: String,
    patterns: Vec<Regex>,
    allowed_hosts: Vec<String>,
    headers: Vec<String>,
}
impl Rule {
    fn find<'a>(&self, value: &'a str) -> Result<Option<&'a str>> {
        for pattern in &self.patterns {
            if let Some(found) = pattern.find(value).map_err(|_| Error::RegexRuntime)? {
                return Ok(Some(found.as_str()));
            }
        }
        Ok(None)
    }
}
pub struct CredentialRules {
    rules: Vec<Rule>,
    level: String,
    auth_headers: Vec<String>,
    safe: Vec<String>,
    min_length: f64,
    diversity: f64,
    entropy: f64,
    hash: String,
}
impl Default for CredentialRules {
    fn default() -> Self {
        Self {
            rules: vec![],
            level: "standard".into(),
            auth_headers: [
                "authorization",
                "x-api-key",
                "api-key",
                "x-auth-token",
                "apikey",
                "x-goog-api-key",
            ]
            .map(str::to_owned)
            .into(),
            safe: vec![],
            min_length: 20.,
            diversity: 0.5,
            entropy: 3.5,
            hash: String::new(),
        }
    }
}

impl CredentialRules {
    pub fn rules_count(&self) -> usize {
        self.rules.len()
    }
    pub fn policy_hash(&self) -> &str {
        &self.hash
    }
    /// All configured authentication fields count, even when excluded from
    /// detection or empty. Subscription consumers retain the refusal decision.
    pub fn is_credential_header(&self, name: &str) -> bool {
        self.auth_headers
            .iter()
            .any(|header| header.eq_ignore_ascii_case(name))
            || self.rules.iter().any(|rule| {
                rule.headers
                    .iter()
                    .any(|header| header.eq_ignore_ascii_case(name))
            })
    }
    pub fn expected_hosts(&self, detection: &Detection) -> &[String] {
        self.rules
            .iter()
            .find(|rule| rule.name == detection.classified)
            .map_or(&[], |rule| rule.allowed_hosts.as_slice())
    }
    pub fn classify_headers(
        &self,
        key: &hmac::Key,
        headers: &[Header<'_>],
    ) -> Result<Vec<Finding>> {
        self.detect(key, headers)?
            .into_iter()
            .map(|mut detection| {
                classify(self, &mut detection)?;
                Ok(detection.finding)
            })
            .collect()
    }
    pub fn detect(&self, key: &hmac::Key, headers: &[Header<'_>]) -> Result<Vec<Detection>> {
        let snapshot = self;
        let mut detections = Vec::<Detection>::new();
        for header in headers {
            let lowered;
            let name: &str = if header
                .name
                .bytes()
                .all(|byte| byte.is_ascii() && !byte.is_ascii_uppercase())
            {
                header.name
            } else {
                lowered = header.name.to_lowercase();
                &lowered
            };
            if snapshot
                .safe
                .iter()
                .any(|pattern| name.contains(pattern.as_str()))
            {
                continue;
            }
            let raw = header.value.expose_secret();
            let single = [raw];
            let auth_values;
            let values: &[&str] = if name == "authorization" {
                auth_values = authorization_values(raw);
                &auth_values
            } else {
                &single
            };
            for &raw in values {
                let extracted = if name == "authorization" {
                    extract(raw)
                } else {
                    None
                };
                let value = extracted.as_ref().map_or(raw, |value| value.as_str());
                let standard = snapshot
                    .auth_headers
                    .iter()
                    .any(|auth| auth.as_str() == name);
                let mut matched = None;
                if standard {
                    for rule in &snapshot.rules {
                        if rule.headers.iter().any(|header| header.as_str() == name)
                            && let Some(value) = rule.find(value)?.filter(|value| !value.is_empty())
                        {
                            matched = Some((value, rule.name.as_str(), "high", 1));
                            break;
                        }
                    }
                }
                if matched.is_none()
                    && standard
                    && name == "authorization"
                    && raw
                        .get(..7)
                        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("Bearer "))
                    && !value.is_empty()
                {
                    // The supported Bearer scheme declares a credential even
                    // when its value fails the entropy heuristic. Classification
                    // grants no permission: unknown values use normal policy,
                    // approval, and audit, including explicit credential denials.
                    matched = Some((value, "unknown_secret", "high", 1));
                }
                if matched.is_none()
                    && ((standard && ["standard", "paranoid"].contains(&snapshot.level.as_str()))
                        || (!standard && snapshot.level == "paranoid"))
                    && looks_secret(snapshot, value)?
                {
                    matched = Some((
                        value,
                        "unknown_secret",
                        if standard { "medium" } else { "low" },
                        2,
                    ));
                }
                if let Some((value, rule, confidence, tier)) = matched {
                    // Repeated copies in one header use the same approval and
                    // must not charge a credential budget more than once.
                    if detections.iter().any(|detection| {
                        detection.finding.header.eq_ignore_ascii_case(header.name)
                            && detection.value.expose_secret() == value
                    }) {
                        continue;
                    }
                    detections.push(Detection {
                        classified: String::new(),
                        value: Secret::new(value),
                        finding: Finding {
                            rule: rule.into(),
                            credential_type: None,
                            header: header.name.into(),
                            fingerprint: fingerprint(key, value),
                            confidence,
                            tier,
                        },
                    });
                }
            }
        }
        Ok(detections)
    }
}
fn fingerprint(key: &hmac::Key, value: &str) -> String {
    hmac::sign(key, &crate::credential_text::source_bytes(value)).as_ref()[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
pub struct Detection {
    pub value: Secret,
    classified: String,
    pub finding: Finding,
}
impl Detection {
    pub fn new(value: Secret, finding: Finding) -> Self {
        Self {
            value,
            finding,
            classified: String::new(),
        }
    }
}
pub fn classify(snapshot: &CredentialRules, detection: &mut Detection) -> Result<()> {
    let mut name = "unknown";
    for rule in &snapshot.rules {
        if rule
            .find(detection.value.expose_secret())?
            .is_some_and(|value| !value.is_empty())
        {
            name = &rule.name;
            break;
        }
    }
    detection.classified = name.into();
    detection.finding.credential_type = Some(if name.is_empty() {
        "unknown".into()
    } else {
        name.to_lowercase()
    });
    Ok(())
}
/// Bearer and Basic encodings cannot contain a comma. Inspect each supported
/// entry when a sender or intermediary has already combined Authorization
/// fields. Keep the original inspection for other authentication syntax.
fn authorization_values(value: &str) -> Vec<&str> {
    if !value.contains(',') {
        return vec![value];
    }
    let mut values = Vec::new();
    let mut other_syntax = false;
    for part in value.split(',') {
        let part = part.trim_matches(python_whitespace);
        if ["bearer ", "basic "].iter().any(|scheme| {
            part.get(..scheme.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
        }) {
            values.push(part);
        } else {
            other_syntax = true;
        }
    }
    if other_syntax {
        values.insert(0, value);
    }
    values
}

fn extract(value: &str) -> Option<Zeroizing<String>> {
    if value
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
    {
        return Some(Zeroizing::new(
            value[7..].trim_matches(python_whitespace).into(),
        ));
    }
    if !value
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("basic "))
    {
        return None;
    }
    let value = value[6..].trim_matches(python_whitespace);
    let decoded = decode_basic_credentials(value.as_bytes())?;
    let decoded = std::str::from_utf8(&decoded).ok()?;
    decoded
        .split_once(':')
        .map(|(_, password)| Zeroizing::new(password.into()))
}

/// Share the guard's accepted Basic encoding with gateway token detection and
/// selection, so a padding alias cannot escape credential binding checks.
pub fn decode_basic_credentials(value: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    // The pinned Python validate=True accepts non-canonical pad bits, but
    // rejects missing/redundant padding and padding before subsequent data.
    let first_pad = value
        .iter()
        .position(|byte| *byte == b'=')
        .unwrap_or(value.len());
    if value[first_pad..].iter().any(|byte| *byte != b'=') {
        return None;
    }
    let tail = first_pad % 4;
    let padding = value.len() - first_pad;
    if !matches!((tail, padding), (0, 0) | (2, 2) | (3, 1)) {
        return None;
    }
    let config = GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent);
    Some(Zeroizing::new(
        GeneralPurpose::new(&alphabet::STANDARD, config)
            .decode(&value[..if tail == 0 { first_pad } else { value.len() }])
            .ok()?,
    ))
}
fn looks_secret(config: &CredentialRules, value: &str) -> Result<bool> {
    let length = value.chars().count();
    if (length as f64) < config.min_length {
        return Ok(false);
    }
    if length == 0 {
        return Err(Error::EntropyRuntime);
    }
    // Preserve Python Counter insertion order and summation order.
    let mut counts = Vec::<(char, usize)>::new();
    let mut indices = HashMap::new();
    for ch in value.chars() {
        let index = *indices.entry(ch).or_insert_with(|| {
            counts.push((ch, 0));
            counts.len() - 1
        });
        counts[index].1 += 1;
    }
    if counts.len() as f64 / (length as f64) < config.diversity {
        return Ok(false);
    }
    let entropy = -counts
        .into_iter()
        .map(|(_, count)| {
            let p = count as f64 / length as f64;
            p * p.log2()
        })
        .sum::<f64>();
    Ok(entropy >= config.entropy)
}
fn strings(value: Option<&Value>, default: &[&str]) -> Result<Vec<String>> {
    match value {
        None => Ok(default.iter().map(|value| (*value).into()).collect()),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or(Error::InvalidConfig)
            })
            .collect(),
        _ => Err(Error::InvalidConfig),
    }
}
pub fn compile_rules(source: &Value) -> Result<(CredentialRules, LoadReport)> {
    if !source.is_object() {
        return Err(Error::InvalidConfig);
    }
    let mut snapshot = CredentialRules::default();
    if let Some(hash) = source.get("policy_hash") {
        snapshot.hash = hash.as_str().ok_or(Error::InvalidConfig)?.into();
    }
    let config = source
        .get("addons")
        .map(|addons| addons.as_object().ok_or(Error::InvalidConfig))
        .transpose()?
        .and_then(|addons| addons.get("credential_guard"))
        .map(|config| config.as_object().ok_or(Error::InvalidConfig))
        .transpose()?;
    if let Some(config) = config {
        if let Some(level) = config.get("detection_level") {
            snapshot.level = level.as_str().ok_or(Error::InvalidConfig)?.into();
        }
        if let Some(headers) = config.get("standard_auth_headers") {
            snapshot.auth_headers = strings(Some(headers), &[])?;
        }
        if let Some(safe) = config.get("safe_headers") {
            snapshot.safe = strings(
                safe.as_object()
                    .ok_or(Error::InvalidConfig)?
                    .get("safe_patterns"),
                &[],
            )?
            .into_iter()
            .map(|pattern| pattern.to_lowercase())
            .collect();
        }
        if let Some(entropy) = config.get("entropy") {
            let entropy = entropy.as_object().ok_or(Error::InvalidConfig)?;
            for (name, target) in [
                ("min_length", &mut snapshot.min_length),
                ("min_charset_diversity", &mut snapshot.diversity),
                ("min_shannon_entropy", &mut snapshot.entropy),
            ] {
                if let Some(value) = entropy.get(name) {
                    *target = if let Some(value) = value.as_bool() {
                        f64::from(value)
                    } else {
                        value.as_f64().ok_or(Error::InvalidConfig)?
                    };
                }
            }
        }
    }
    let defaults = config
        .and_then(|config| config.get("use_default_credential_rules"))
        .map_or(Ok(true), |value| {
            value.as_bool().ok_or(Error::InvalidConfig)
        })?;
    let builtin: Value = serde_json::from_str(include_str!(
        "../../../data/credential_guard/catalogue.json"
    ))
    .expect("generated catalogue");
    let mut configs = if defaults {
        builtin.as_array().unwrap().clone()
    } else {
        vec![]
    };
    if let Some(rules) = source.get("credential_rules") {
        configs.extend(
            rules
                .as_array()
                .ok_or(Error::InvalidConfig)?
                .iter()
                .cloned(),
        );
    }
    let mut report = LoadReport {
        rules_count: 0,
        invalid_patterns: 0,
        invalid_rules: 0,
    };
    for raw in configs {
        let parsed = (|| -> Result<Rule> {
            let raw = raw.as_object().ok_or(Error::InvalidConfig)?;
            let name = raw
                .get("name")
                .and_then(Value::as_str)
                .ok_or(Error::InvalidConfig)?
                .into();
            let patterns = strings(raw.get("patterns"), &[])?;
            let allowed_hosts = strings(raw.get("allowed_hosts"), &[])?;
            let headers = strings(
                raw.get("header_names").filter(|value| !value.is_null()),
                &["authorization", "x-api-key"],
            )?
            .into_iter()
            .map(|header| header.to_lowercase())
            .collect();
            let _suggested_url = raw
                .get("suggested_url")
                .map_or(Ok(""), |value| value.as_str().ok_or(Error::InvalidConfig))?;
            let mut compiled = vec![];
            for pattern in patterns {
                if [r"(.+)+", r"(.*)*", r"(.+)*", r"(.*)+", r"(\w+)+", r"(\d+)+"]
                    .iter()
                    .any(|indicator| pattern.contains(indicator))
                {
                    report.invalid_patterns += 1;
                    continue;
                }
                let pattern = crate::credential_text::source_pattern(&pattern);
                match compile_python_pattern(&pattern, false) {
                    Ok(pattern) => compiled.push(pattern),
                    Err(PatternIssue::Invalid) => report.invalid_patterns += 1,
                    Err(PatternIssue::Compatibility) => return Err(Error::RegexCompatibility),
                }
            }
            Ok(Rule {
                name,
                patterns: compiled,
                allowed_hosts,
                headers,
            })
        })();
        match parsed {
            Ok(rule) => snapshot.rules.push(rule),
            Err(Error::InvalidConfig) => report.invalid_rules += 1,
            Err(error) => return Err(error),
        }
    }
    report.rules_count = snapshot.rules.len();
    Ok((snapshot, report))
}
