//! Core desktop-presentation schema types, revision helpers, and validation
//! retained in `safeyolo-proxy-runtime` (`policy`, `approvals`,
//! `decision_assessment`, `peer_support`). Live desktop/web presentation
//! execution and cleanup live in `safeyolo-host-lifecycle`.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::host_platform;

pub use safeyolo_audit_log::valid_agent_id;

/// Only guest browser navigation and preview lifetime are agent-selectable.
#[derive(schemars::JsonSchema, Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
#[schemars(extend("x-scope" = "Requesting worker run only", "x-lifetime" = "Finite ttl_seconds; independent preview sources survive expiry/revocation", "x-effects" = "Start or reuse a gated desktop and optionally navigate the guest browser. Browser opening and disclosed content cannot be undone.", "x-dependencies" = "Existing desktop.present operator approval and configured presentation prerequisites", "x-gaps" = "Readiness is observed through the existing operator-action owner, not by parsing parameters."))]
pub struct Parameters {
    pub browser_url: Option<String>,
    pub ttl_seconds: u32,
}

impl Default for Parameters {
    fn default() -> Self {
        Self {
            browser_url: None,
            ttl_seconds: 900,
        }
    }
}

impl Parameters {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(1..=86400).contains(&self.ttl_seconds) {
            return Err("ttl_seconds must be an integer from 1 to 86400");
        }
        if let Some(url) = &self.browser_url {
            if url == "about:blank" {
                return Ok(());
            }
            let parsed = url.parse::<hyper::Uri>();
            if url.len() > 8192
                || url.chars().any(|c| c.is_control() || c.is_whitespace())
                || url.contains('\\')
                || parsed.as_ref().is_err()
                || parsed.as_ref().is_ok_and(|uri| {
                    !matches!(uri.scheme_str(), Some("http" | "https"))
                        || uri.host().is_none_or(str::is_empty)
                        || uri.authority().is_some_and(|a| a.as_str().contains('@'))
                })
            {
                return Err(
                    "browser_url must be an absolute HTTP or HTTPS URL without credentials, or about:blank",
                );
            }
        }
        Ok(())
    }
}

#[derive(schemars::JsonSchema, Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    Local,
    Tailnet,
}

#[derive(Debug)]
pub struct Diagnostic {
    pub code: &'static str,
    pub message: &'static str,
    pub operator_details: Option<Value>,
}

impl Diagnostic {
    pub fn json(&self) -> Value {
        json!({"code":self.code,"message":self.message,"graph":"triage-desktop-preview"})
    }

    pub fn operator_json(&self) -> Value {
        let mut value = self.json();
        if let Some(details) = &self.operator_details {
            value["operator_details"] = details.clone();
        }
        value
    }
}

pub fn diagnostic(code: &'static str, message: &'static str) -> Diagnostic {
    Diagnostic {
        code,
        message,
        operator_details: None,
    }
}

/// Bind the selected exposure, listener and desktop settings. Display readiness
/// is checked separately; a temporarily unavailable display does not change policy.
pub fn configuration_revision() -> Result<String, Diagnostic> {
    let settings = crate::native_config::host_settings().map_err(|_| {
        diagnostic(
            "host_settings_unavailable",
            "The host desktop settings are unavailable.",
        )
    })?;
    Ok(crate::approvals::pending::digest(&json!({
        "action_id":crate::operator_actions::DESKTOP_PRESENT,
        "semantics":2,"instance_id":instance_id()?,"desktop":settings.desktop,"share":settings.command_centre.share
    })))
}

pub fn instance_id() -> Result<String, Diagnostic> {
    crate::native_config::read(&host_platform::config_path())
        .ok()
        .and_then(|config| {
            crate::command_centre::Host::from_config(&config)
                .ok()
                .flatten()
        })
        .and_then(|host| host.instance_id().ok())
        .ok_or_else(|| {
            diagnostic(
                "instance_unavailable",
                "The durable SafeYolo instance identity is unavailable.",
            )
        })
}

pub mod web {
    use super::*;

    #[derive(schemars::JsonSchema, Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    #[schemars(extend("x-scope" = "Requesting worker run and exact guest HTTP port/audience", "x-lifetime" = "Finite ttl_seconds; stop or expiry disconnects only this publication", "x-effects" = "Open a gated local or tailnet HTTP publication without a desktop", "x-dependencies" = "Existing preview authority, verified guest-port transport and host Tailscale Serve authority for tailnet", "x-gaps" = "A URL is not evidence of app health or operator-device reachability"))]
    pub struct Parameters {
        pub guest_port: u16,
        pub audience: Route,
        #[serde(default)]
        pub tailnet_port: Option<u16>,
        #[serde(default = "default_ttl")]
        pub ttl_seconds: u32,
    }

    fn default_ttl() -> u32 {
        900
    }

    pub fn parse_ttl(value: &str) -> Result<u32, &'static str> {
        let (amount, multiplier) = match value.as_bytes().last() {
            Some(b'd') => (&value[..value.len() - 1], 86_400),
            Some(b'h') => (&value[..value.len() - 1], 3_600),
            Some(b'm') => (&value[..value.len() - 1], 60),
            Some(b's') => (&value[..value.len() - 1], 1),
            _ => (value, 1),
        };
        amount
            .parse::<u32>()
            .ok()
            .and_then(|amount| amount.checked_mul(multiplier))
            .filter(|seconds| *seconds > 0)
            .ok_or("publication --ttl requires positive whole seconds or a duration such as 30m, 4h or 3d that fits in 32-bit seconds")
    }

    pub fn format_ttl(seconds: u32) -> String {
        for (unit_seconds, unit) in [(86_400, "day"), (3_600, "hour"), (60, "minute")] {
            if seconds >= unit_seconds && seconds.is_multiple_of(unit_seconds) {
                let count = seconds / unit_seconds;
                let plural = if count == 1 { "" } else { "s" };
                return format!("{count} {unit}{plural}");
            }
        }
        let plural = if seconds == 1 { "" } else { "s" };
        format!("{seconds} second{plural}")
    }

    pub fn invalid_parameters() -> Diagnostic {
        diagnostic(
            "invalid_publication_parameters",
            "The saved publication parameters cannot be read. Inspect this request before a new publication.",
        )
    }

    impl Parameters {
        pub fn validate(&self) -> Result<(), &'static str> {
            if self.guest_port == 0 || self.tailnet_port == Some(0) {
                return Err("guest and tailnet ports must be from 1 to 65535");
            }
            // These are SafeYolo's proxy/control ports, not app listeners. Keep
            // the historical arbitrary-port preview boundary.
            if matches!(self.guest_port, 8080 | 9090) {
                return Err(
                    "guest ports 8080 and 9090 are reserved for SafeYolo plumbing; select the app's HTTP port",
                );
            }
            if self.audience == Route::Local && self.tailnet_port.is_some() {
                return Err("tailnet_port requires the tailnet audience");
            }
            if self.ttl_seconds == 0 {
                return Err("ttl_seconds must be greater than zero");
            }
            Ok(())
        }

        pub fn key(&self, agent_id: &str) -> String {
            format!(
                "web:{agent_id}:{}:{}:{}",
                self.guest_port,
                if self.audience == Route::Tailnet {
                    "tailnet"
                } else {
                    "local"
                },
                self.tailnet_port.unwrap_or_default()
            )
        }
    }

    pub fn configuration_revision() -> Result<String, Diagnostic> {
        Ok(crate::approvals::pending::digest(&json!({
            "action_id":crate::operator_actions::WEB_PRESENT,
            "semantics":1,"instance_id":instance_id()?
        })))
    }
}
