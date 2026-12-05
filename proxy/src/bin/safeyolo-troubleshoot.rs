//! Direct host entry point for an operator whose main CLI cannot start.
use safeyolo_proxy::{Error, host_commands, operator_output};
use std::ffi::OsString;

#[path = "safeyolo/selection.rs"]
mod selection;

#[tokio::main]
async fn main() {
    match run().await {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}

async fn run() -> Result<i32, Error> {
    let mut args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if host_commands::troubleshooting_reader(&args).await? {
        return Ok(0);
    }
    let mut json = false;
    let (selected, explicit_root) = selection::selection(&mut args, &mut json)?;
    const HELP: &str = "Usage: safeyolo-troubleshoot [--instance-dir PATH | --config FILE] [--json] AGENT\nLet the running agent investigate instance-wide operational state. Describe the failure in its existing chat. Press Ctrl-C to close.";
    if matches!(args.as_slice(), [flag] if flag == "--help" || flag == "-h") {
        println!("{HELP}");
        return Ok(0);
    }
    if matches!(args.as_slice(), [flag] if flag == "--version") {
        println!(
            "safeyolo-troubleshoot {} commit={} profile={}",
            env!("CARGO_PKG_VERSION"),
            env!("SAFEYOLO_BUILD_REVISION"),
            env!("SAFEYOLO_BUILD_PROFILE")
        );
        return Ok(0);
    }
    if args.last().is_some_and(|arg| arg == "--json") {
        json = true;
        args.pop();
    }
    let [name] = args.as_slice() else {
        return Err(HELP.into());
    };
    let name = name
        .to_str()
        .filter(|name| !name.starts_with('-'))
        .ok_or(HELP)?;
    let (_, config) = selection::paths(selected, explicit_root, false);
    operator_output::set_json_requested(json);
    host_commands::open_troubleshooting(&config, name).await
}
