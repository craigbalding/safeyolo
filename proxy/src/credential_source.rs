//! The operator's saved host source preference and nonsecret readiness view.

use crate::{
    Error, cli_spec, credentials,
    native_config::{self, CredentialSource},
};
use hyper::Method;
use serde_json::Value;
use std::path::Path;

pub async fn provider_state(config: &Path) -> &'static str {
    let configured = match native_config::read(config) {
        Ok(config) => config
            .native_settings
            .and_then(|settings| settings.onepassword_executable),
        Err(_) => return "unknown",
    };
    // The CLI's environment cannot establish proxy authentication. Ask the
    // actual consumer; a stopped or unreadable proxy remains explicitly unknown.
    match crate::native_client::admin(
        config,
        "/admin/credentials/provider",
        Method::GET,
        Value::Null,
        std::time::Duration::from_secs(12),
    )
    .await
    {
        Ok(value) => match value["readiness"].as_str() {
            Some("usable") => "usable",
            Some("missing") => "missing",
            Some("unavailable") => "unavailable",
            _ => "unknown",
        },
        Err(_) if crate::credential_resolver::executable(configured.as_deref()).is_none() => {
            "missing"
        }
        Err(_) => "unknown",
    }
}

pub fn provider_label(state: &str) -> &'static str {
    match state {
        "missing" => "unavailable (op CLI not installed)",
        "unavailable" => "installed; proxy authentication unavailable",
        "usable" => "usable by the proxy (API keys and bearer tokens)",
        _ => "readiness unknown",
    }
}

pub fn preference(config: &Path) -> Result<Option<CredentialSource>, Error> {
    Ok(native_config::read(config)?
        .native_settings
        .and_then(|settings| settings.preferred_credential_source))
}

pub fn local_state(config: &Path) -> &'static str {
    let Ok(config) = native_config::read(config) else {
        return "unavailable";
    };
    let data = config.data_dir();
    match credentials::storage(&data) {
        Ok(None) => "not configured",
        Ok(Some(_)) if !data.join("credentials.enc").is_file() => "unavailable",
        Ok(Some(credentials::Storage::Passphrase)) => "locked (passphrase)",
        Ok(Some(credentials::Storage::Local)) => match credentials::open_existing(&data)
            .and_then(|vault| vault.map(|vault| vault.metadata()).transpose())
        {
            Ok(Some(entries)) if entries.is_empty() => "empty",
            Ok(Some(_)) => "configured",
            _ => "unavailable",
        },
        Err(_) => "unavailable",
    }
}

pub async fn select(config: &Path, change: bool) -> Result<Option<CredentialSource>, Error> {
    let saved = preference(config)?;
    if !change && saved.is_some() {
        return Ok(saved);
    }
    let provider = provider_state(config).await;
    println!(
        "{}",
        cli_spec::template(
            "credentials",
            "source",
            &[
                ("local_state", local_state(config)),
                ("provider_state", provider_label(provider))
            ]
        )
    );
    let default = if saved == Some(CredentialSource::Onepassword) {
        "2"
    } else {
        "1"
    };
    let choice = cli_spec::choose(
        "credentials",
        "source",
        &[("default", default)],
        Some(default),
    )?;
    let Some(choice) = choice else {
        println!(
            "{}",
            cli_spec::template("credentials", "source_cancelled", &[])
        );
        return Ok(None);
    };
    let source = if choice == "1" {
        CredentialSource::Local
    } else {
        CredentialSource::Onepassword
    };
    native_config::set_credential_source(config, source).await?;
    if source == CredentialSource::Onepassword && provider != "usable" {
        require_provider(config).await?;
        println!(
            "{}",
            cli_spec::template(
                "credentials",
                "source_unready",
                &[(
                    "command",
                    &crate::operator_output::instance_command(config)?
                )]
            )
        );
        return Ok(None);
    }
    Ok(Some(source))
}

pub async fn require_provider(config: &Path) -> Result<bool, Error> {
    let state = provider_state(config).await;
    if state == "usable" {
        println!(
            "{}",
            cli_spec::template("credentials", "provider_usable", &[])
        );
        return Ok(true);
    }
    println!(
        "{}",
        cli_spec::template(
            "credentials",
            match state {
                "missing" => "provider_missing",
                "unavailable" => "provider_unusable",
                _ => "provider_unknown",
            },
            &[]
        )
    );
    crate::terminal_input::choice(
        &cli_spec::template("credentials", "provider_prompt", &[]),
        &[],
        None,
        "Choose q.",
    )?;
    Ok(false)
}
