//! Host diagnostics and OCI guest/component acquisition.
//!
//! Separated from `safeyolo-proxy-runtime` so the core proxy daemon crate does
//! not compile or link `oci-client`, `reqwest`, or host-only CLI diagnostics
//! and upgrade flows.

use std::{ffi::OsString, path::Path, pin::Pin};

use safeyolo_proxy::Error;

pub mod guest_acquire;
#[path = "../host_doctor.rs"]
pub mod host_doctor;

/// Register the `safeyolo-host` doctor handler so interactive operator sessions
/// running inside `safeyolo-proxy-runtime` can still invoke `doctor`.
pub fn install() {
    safeyolo_proxy::host_commands::install_doctor_handler(doctor_handler);
}

fn doctor_handler<'a>(
    config: &'a Path,
    options: &'a [String],
) -> Pin<Box<dyn std::future::Future<Output = Result<i32, Error>> + Send + 'a>> {
    Box::pin(host_doctor::run(config, options))
}

/// Dispatch `safeyolo` host commands, handling `doctor` here before delegating
/// remaining host commands to `safeyolo_proxy::host_commands::run`.
pub async fn run_host(config: &Path, arguments: &[String]) -> Result<i32, Error> {
    let selected_arguments = safeyolo_proxy::operator_output::without_json(arguments);
    let arguments = selected_arguments.as_slice();
    let config = safeyolo_proxy::host_commands::normalize_config_path(config)?;
    if let [command, options @ ..] = arguments
        && command == "doctor"
    {
        return safeyolo_proxy::host_platform::in_config(config, async {
            host_doctor::run(&safeyolo_proxy::host_platform::config_path(), options).await
        })
        .await;
    }
    safeyolo_proxy::host_commands::run(config, arguments).await
}

/// Dispatch `safeyolo guest ...` (OCI download, acquire, upgrade, rollback, kernel-assets).
pub async fn run_guest(root: &Path, arguments: &[OsString]) -> Result<(), Error> {
    guest_acquire::run(root, arguments).await
}

/// Dispatch `safeyolo upgrade ...` (complete installed host/guest pair upgrade).
pub async fn upgrade_components(root: &Path, arguments: &[OsString]) -> Result<(), Error> {
    guest_acquire::upgrade_components(root, arguments).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn run_host_normalizes_relative_config_and_routes_doctor_with_json_stripped() {
        let normalized =
            safeyolo_proxy::host_commands::normalize_config_path(Path::new("config.toml")).unwrap();
        assert!(normalized.is_absolute(), "{normalized:?}");
        assert_eq!(
            normalized.parent(),
            Some(std::env::current_dir().unwrap().as_path())
        );

        let error = run_host(
            Path::new("config.toml"),
            &[
                "--json".to_owned(),
                "doctor".to_owned(),
                "--unknown-flag".to_owned(),
            ],
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("doctor --help"), "{error}");

        let code = run_host(
            Path::new("config.toml"),
            &["--json".to_owned(), "agent".to_owned(), "--help".to_owned()],
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
    }
}
