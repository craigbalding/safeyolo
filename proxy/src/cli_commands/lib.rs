//! Interactive operator CLI commands, Coord operator sessions, Mattermost
//! projection/rendering, and interactive demo flows.
//!
//! Separated from `safeyolo-proxy-runtime` so the core proxy daemon crate does
//! not compile or link interactive CLI dependencies (`rustyline`, `qrcode`,
//! `pulldown-cmark`).

use std::path::Path;

use safeyolo_proxy::Error;

pub mod coord_operator;
pub mod coord_timeline;
pub mod demo;
pub mod lab;
pub mod mattermost;
pub mod operator_commands;
pub mod tls_commands;

/// Dispatch `safeyolo coord ...`, handling interactive CLI, brief, catch-up,
/// Mattermost, and combined `--help` here before delegating room/broker
/// commands to `safeyolo_proxy::coord_rooms::run`.
pub async fn run_coord(config: &Path, arguments: &[String]) -> Result<(), Error> {
    let selected_arguments = safeyolo_proxy::operator_output::without_json(arguments);
    let arguments = selected_arguments.as_slice();
    if arguments.first().is_some_and(|v| v == "mattermost") {
        return mattermost::run(config, &arguments[1..]).await;
    }
    if arguments
        .first()
        .is_some_and(|v| matches!(v.as_str(), "send" | "chat" | "watch" | "history"))
    {
        return coord_operator::run(config, arguments).await;
    }
    if let [kind, options @ ..] = arguments
        && kind == "catch-up"
    {
        return coord_operator::catch_up::run(config, options).await;
    }
    if let [kind, options @ ..] = arguments
        && kind == "brief"
    {
        if options.is_empty() || options == ["--help"] {
            println!("{}", coord_operator::BRIEF_HELP);
            println!("{}", safeyolo_coord_runtime::coord_rooms::signals_help());
            return Ok(());
        }
        let root = config.parent().ok_or("instance root is missing")?;
        let result = coord_operator::run_brief(root, options)?;
        safeyolo_proxy::operator_output::coord(&result)?;
        return Ok(());
    }
    if let [help] = arguments
        && help == "--help"
    {
        safeyolo_coord_runtime::coord_rooms::print_help_with_cli(
            coord_operator::HELP,
            coord_operator::BRIEF_HELP,
            coord_operator::catch_up::HELP,
            mattermost::HELP,
        );
        return Ok(());
    }
    safeyolo_coord_runtime::coord_rooms::run(config, arguments).await
}

/// Dispatch `safeyolo` host commands, handling interactive `agent watch` here
/// before delegating the remaining host commands to `safeyolo_host::run_host`.
pub async fn run_host(config: &Path, arguments: &[String]) -> Result<i32, Error> {
    let selected_arguments = safeyolo_proxy::operator_output::without_json(arguments);
    let arguments = selected_arguments.as_slice();
    let config = safeyolo_proxy::host_commands::normalize_config_path(config)?;
    if let [kind, operation, rest @ ..] = arguments
        && kind == "agent"
        && operation == "watch"
    {
        return safeyolo_proxy::host_platform::in_config(config, async {
            if rest.is_empty() || rest == ["--help"] {
                println!("{}", safeyolo_coord_runtime::agent_watch::HELP);
            } else {
                let agent = safeyolo_host_lifecycle::host_commands::resolve_agent(&rest[0])?;
                coord_operator::watch_agent(
                    &safeyolo_proxy::host_platform::config_path(),
                    agent,
                    &rest[1..],
                )
                .await?;
            }
            Ok(0)
        })
        .await;
    }
    safeyolo_host::run_host(&config, arguments).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn run_host_normalizes_relative_config_and_strips_json_for_agent_watch() {
        let normalized =
            safeyolo_proxy::host_commands::normalize_config_path(Path::new("config.toml")).unwrap();
        assert!(normalized.is_absolute(), "{normalized:?}");
        assert_eq!(
            normalized.parent(),
            Some(std::env::current_dir().unwrap().as_path())
        );
        assert_eq!(
            normalized.file_name().and_then(|n| n.to_str()),
            Some("config.toml")
        );

        let code = run_host(
            Path::new("config.toml"),
            &[
                "--json".to_owned(),
                "agent".to_owned(),
                "watch".to_owned(),
                "--help".to_owned(),
            ],
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
    }

    #[tokio::test]
    async fn run_coord_strips_json_before_cli_help_dispatch() {
        run_coord(
            Path::new("/tmp/unused/config.toml"),
            &["--json".to_owned(), "--help".to_owned()],
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn run_host_routes_doctor_to_the_host_component() {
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
    }
}
