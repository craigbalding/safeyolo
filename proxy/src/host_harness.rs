//! Shipped harness identities and launch capabilities. Adapters own behavior.

use crate::Error;
use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Serialize)]
pub(crate) struct Harness {
    pub name: &'static str,
    pub label: &'static str,
    pub setup: &'static str,
    pub supervised_setup: &'static str,
    pub authentication: &'static [&'static str],
    pub interaction: &'static [&'static str],
}

pub(crate) const SHIPPED: &[Harness] = &[
    Harness {
        name: "claude",
        label: "Claude Code",
        setup: "claude-host-setup.sh",
        supervised_setup: "claude-coord-host-setup.sh",
        authentication: &["client", "host-vault"],
        interaction: &["interactive", "structured", "supervised"],
    },
    Harness {
        name: "codex",
        label: "Codex",
        setup: "codex-host-setup.sh",
        supervised_setup: "codex-coord-host-setup.sh",
        authentication: &["client", "host-vault"],
        interaction: &["interactive", "structured", "supervised"],
    },
    Harness {
        name: "pi",
        label: "Pi",
        setup: "pi-host-setup.sh",
        supervised_setup: "pi-coord-host-setup.sh",
        authentication: &["client"],
        interaction: &["interactive", "structured", "supervised"],
    },
];

pub(crate) fn named(name: &str) -> Option<&'static Harness> {
    let name = name.strip_prefix('@').unwrap_or(name);
    SHIPPED.iter().find(|h| h.name == name)
}

pub(crate) fn resolve_script(root: &Path, script: &str) -> Result<String, Error> {
    let Some(selector) = script.strip_prefix('@') else {
        return Ok(script.into());
    };
    let path = if let Some(h) = named(selector) {
        setup(root, h.name)?.0
    } else if let Some(h) = selector.strip_suffix("-coord").and_then(named) {
        root.join("assets/contrib").join(h.supervised_setup)
    } else {
        return Err(format!("unknown harness setup selector {script}; use --harness claude, codex or pi, or an explicit --host-script PATH").into());
    };
    Ok(path
        .to_str()
        .ok_or("host script path must be UTF-8")?
        .into())
}

/// A configured script name is display metadata, not proof of running code.
pub(crate) fn from_script(script: &Path) -> Option<&'static Harness> {
    let name = script.file_name()?.to_str()?;
    SHIPPED
        .iter()
        .find(|h| name == h.setup || name == h.supervised_setup)
}

/// Selection and authentication require the actual installed ordinary adapter.
pub(crate) fn installed(root: &Path, script: &Path) -> Option<&'static Harness> {
    let script = script.canonicalize().ok()?;
    SHIPPED.iter().find(|h| {
        root.join("assets/contrib")
            .join(h.setup)
            .canonicalize()
            .is_ok_and(|p| p == script)
    })
}

pub(crate) fn setup(root: &Path, name: &str) -> Result<(PathBuf, &'static str), Error> {
    let harness = named(name).ok_or_else(|| {
        format!("no shipped first-launch setup for harness {name}; available: claude, codex, pi")
    })?;
    let path = root.join("assets/contrib").join(harness.setup);
    let path = path.canonicalize().map_err(|_| format!("packaged {} setup is missing or unreadable: {}. Repair the host package in this instance, then repeat --harness {}", harness.label, crate::operator_output::path(&path), harness.name))?;
    Ok((path, harness.label))
}
