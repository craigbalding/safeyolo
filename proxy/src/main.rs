use std::{io::Write, path::PathBuf};

use safeyolo_proxy::{Config, Error};
use tokio::signal::unix::{SignalKind, signal};

#[tokio::main]
async fn main() -> Result<(), Error> {
    safeyolo_proxy::set_build_revision(env!("SAFEYOLO_BUILD_REVISION"));
    safeyolo_proxy::set_definition_version(env!("SAFEYOLO_DEFINITION_VERSION"));
    let mut startup = safeyolo_proxy::startup_timings::StartupTimings::new("process");
    let mut arguments = std::env::args().skip(1);
    match arguments.next().as_deref() {
        Some("--version") => {
            println!(
                "safeyolo-proxy {} commit={} profile={}",
                env!("CARGO_PKG_VERSION"),
                env!("SAFEYOLO_BUILD_REVISION"),
                env!("SAFEYOLO_BUILD_PROFILE"),
            );
            return Ok(());
        }
        Some("--config") => {}
        Some("--help") => {
            println!(
                "safeyolo-proxy --config config.toml [--dangerously-allow-root]\nsafeyolo-proxy --version\n\nTo run as root, use --dangerously-allow-root or set SAFEYOLO_DANGEROUSLY_ALLOW_ROOT=1 for this invocation.\nconfig.toml owns paths, listeners and runtime settings.\npolicy.toml owns host policy and named controls.\nRelative paths belong to the config.toml directory.\nCtrl-C stops this foreground process; SIGHUP reloads configuration.\nEmbedded development launchers may still pass their internal JSON configuration."
            );
            return Ok(());
        }
        _ => return Err("usage: safeyolo-proxy --config config.toml [--dangerously-allow-root] | --version | --help".into()),
    }
    let config_path = PathBuf::from(arguments.next().ok_or("--config needs a path")?);
    match arguments.next().as_deref() {
        None => {}
        Some(safeyolo_proxy::host_root::FLAG) if arguments.next().is_none() => {
            safeyolo_proxy::host_root::allow_by_flag();
        }
        Some(_) => return Err("unexpected command argument".into()),
    }
    safeyolo_proxy::host_root::refuse_root("run the proxy")?;
    // Register before readiness so a launcher can signal immediately after observing it.
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut reload = signal(SignalKind::hangup())?;
    let read_config = || {
        if config_path.extension().and_then(|value| value.to_str()) == Some("toml") {
            safeyolo_proxy::native_config::read(&config_path)
        } else {
            Config::read(&config_path)
        }
    };
    let mut config = read_config()?;
    startup.record("configuration");
    safeyolo_proxy_app::install_hooks();
    safeyolo_host_lifecycle::host_commands::prepare_proxy(&mut config).await?;
    startup.record("derived_listeners");
    let native_root = config.native_config_dir.clone();
    let mut proxy = safeyolo_proxy_app::start_proxy(config).await?;
    startup.record("runtime_and_listeners");
    if let Some(root) = native_root {
        safeyolo_host_lifecycle::host_commands::record_proxy(&root)?;
    }
    startup.record("process_record");
    loop {
        tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            _ = reload.recv() => match read_config() {
                Ok(config) => if let Err(error) = proxy.reload(config).await { eprintln!("configuration reload failed: {error}"); },
                Err(error) => eprintln!("configuration reload failed: {error}"),
            },
            _ = proxy.wait_for_service_catalog_check() => {
                if let Err(error) = proxy.reload_services_if_changed().await {
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "Service watcher reload failed: {}",
                        safeyolo_proxy::network_guard::sanitize(&error.to_string()),
                    );
                }
            },
            _ = proxy.wait_for_policy_check() => {
                if let Err(error) = proxy.reload_policy_if_changed().await {
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "Policy watcher reload failed: {}",
                        safeyolo_proxy::network_guard::sanitize(&error.to_string()),
                    );
                }
            },
        }
    }
    proxy.shutdown().await;
    Ok(())
}
