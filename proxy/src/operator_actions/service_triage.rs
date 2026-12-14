use serde::Deserialize;
use serde_json::{Value, json};

pub(crate) const ACTION: &str = "service.triage";
pub(crate) const COLLECTION: &str = "service_triage_grants";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Parameters {
    pub unit: String,
    #[serde(default = "default_ttl")]
    pub ttl_seconds: u32,
}

fn default_ttl() -> u32 {
    1800
}

impl Parameters {
    pub fn parse(value: Value) -> crate::approvals::Result<Self> {
        let parameters: Self = serde_json::from_value(value)
            .map_err(|_| crate::approvals::invalid("supply unit and optional ttl_seconds"))?;
        let unit = &parameters.unit;
        if !valid_unit(unit) || !(60..=3600).contains(&parameters.ttl_seconds) {
            return Err(crate::approvals::invalid(
                "use an exact systemd service name and 60–3600 seconds",
            ));
        }
        Ok(parameters)
    }

    pub fn value(&self) -> Value {
        json!({"unit":self.unit,"ttl_seconds":self.ttl_seconds})
    }
}

pub(super) fn valid_unit(unit: &str) -> bool {
    valid_unit_kind(unit, ".service")
}

pub(super) fn valid_unit_kind(unit: &str, suffix: &str) -> bool {
    !(unit.len() > 255
        || unit.len() <= suffix.len()
        || !unit.as_bytes()[0].is_ascii_alphanumeric()
        || !unit.ends_with(suffix)
        || !unit
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.@:-".contains(&c))
        || unit
            .strip_suffix(suffix)
            .is_some_and(|stem| stem.ends_with('@')))
}

pub(crate) fn available() -> bool {
    cfg!(target_os = "linux")
        && std::path::Path::new("/run/systemd/system").is_dir()
        && std::path::Path::new("/usr/bin/systemctl").is_file()
}

#[cfg(target_os = "linux")]
pub(super) mod linux;

pub(crate) async fn observe(parameters: &Parameters, view: &str) -> Result<Value, &'static str> {
    #[cfg(target_os = "linux")]
    return linux::observe(parameters, view).await;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (parameters, view);
        Err("Linux systemd service triage is unavailable on this host")
    }
}
