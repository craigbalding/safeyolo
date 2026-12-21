#[path = "../../scripts/rust_build_identity.rs"]
pub mod build_identity;

fn main() {
    let revision = build_identity::revision(option_env!("SAFEYOLO_BUILD_REVISION"));
    if std::env::args().skip(1).collect::<Vec<_>>().as_slice() == ["--version"] {
        println!(
            "safeyolo-host-executor {} commit={} profile={} target={}",
            env!("CARGO_PKG_VERSION"),
            revision,
            env!("SAFEYOLO_BUILD_PROFILE"),
            env!("SAFEYOLO_HOST_EXECUTOR_TARGET"),
        );
        return;
    }
    #[cfg(target_os = "macos")]
    if let Some(result) =
        safeyolo_host_executor::macos::command(&std::env::args().skip(1).collect::<Vec<_>>())
    {
        if let Err(error) = result {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(unix)]
    if let Some(result) =
        safeyolo_host_executor::endpoints::command(&std::env::args().skip(1).collect::<Vec<_>>())
    {
        if let Err(error) = result {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(windows)]
    if let Some(result) =
        safeyolo_host_executor::windows::command(std::env::args().skip(1).collect())
    {
        if let Err(error) = result {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    if let Err(error) = safeyolo_host_executor::server::command(std::env::args().skip(1).collect())
    {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
