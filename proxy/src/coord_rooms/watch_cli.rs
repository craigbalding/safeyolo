//! Host/operator CLI watcher for Coord Work changes via Admin API long-poll.
use super::{Error, Path};
use crate::operator_output;
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::time::Duration;

const DEFAULT_TIMEOUT_SECONDS: f64 = 30.0;
const MAX_TIMEOUT_SECONDS: f64 = 60.0;
const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 200;

struct WatchOptions {
    since: String,
    work_id: Option<String>,
    timeout_seconds: f64,
    limit: usize,
    once: bool,
}

fn parse_args(args: &[String]) -> Result<(String, WatchOptions), Error> {
    let mut positional = Vec::new();
    let mut seen = BTreeSet::new();
    let mut options = WatchOptions {
        since: "latest".to_owned(),
        work_id: None,
        timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
        limit: DEFAULT_LIMIT,
        once: false,
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if !arg.starts_with("--") {
            positional.push(arg.as_str());
            continue;
        }
        if !seen.insert(arg.as_str()) {
            return Err(format!("duplicate option {arg}").into());
        }
        if arg == "--once" {
            options.once = true;
            continue;
        }
        let value = iter
            .next()
            .ok_or_else(|| format!("{arg} requires a value"))?;
        match arg.as_str() {
            "--since" => {
                if value != "latest" {
                    let parsed = value
                        .parse::<i64>()
                        .map_err(|_| "--since must be a non-negative integer or 'latest'")?;
                    if parsed < 0 {
                        return Err("--since must be a non-negative integer or 'latest'".into());
                    }
                }
                options.since = value.clone();
            }
            "--work-id" => {
                if value.is_empty()
                    || value.len() > 256
                    || value.bytes().any(|b| b.is_ascii_control() || b == b' ')
                {
                    return Err("invalid --work-id value".into());
                }
                options.work_id = Some(value.clone());
            }
            "--timeout" => {
                let parsed = value
                    .parse::<f64>()
                    .map_err(|_| "--timeout must be a number between 0 and 60")?;
                if !parsed.is_finite() || !(0.0..=MAX_TIMEOUT_SECONDS).contains(&parsed) {
                    return Err("--timeout must be a number between 0 and 60".into());
                }
                options.timeout_seconds = parsed;
            }
            "--limit" => {
                let parsed = value
                    .parse::<usize>()
                    .map_err(|_| "--limit must be between 1 and 200")?;
                if !(1..=MAX_LIMIT).contains(&parsed) {
                    return Err("--limit must be between 1 and 200".into());
                }
                options.limit = parsed;
            }
            _ => return Err(format!("unknown work watch option: {arg}").into()),
        }
    }
    let [room] = positional.as_slice() else {
        return Err(crate::cli_spec::usage::COORD_WORK_WATCH.into());
    };
    Ok(((*room).to_owned(), options))
}

fn format_event_line(event: &Value) -> String {
    let cursor = event["cursor"].as_i64().unwrap_or(0);
    let work_id = event["work_id"].as_str().unwrap_or("-");
    let version = event["version"].as_i64().unwrap_or(0);
    let state = event["state"].as_str().unwrap_or("-");
    let op = event["operation_type"].as_str().unwrap_or("-");
    let actor_kind = event["actor_kind"].as_str().unwrap_or("-");
    let actor_id = event["actor_id"].as_str().unwrap_or("-");
    format!("#{cursor}  {work_id}  v{version}  {state}  {op}  {actor_kind}:{actor_id}")
}

fn build_wait_path(
    room: &str,
    cursor: &str,
    timeout_seconds: f64,
    limit: usize,
    work_id: Option<&str>,
) -> String {
    let mut query = format!(
        "since={}&timeout={}&limit={}",
        crate::coord_tools::segment(cursor),
        timeout_seconds,
        limit
    );
    if let Some(id) = work_id {
        query.push_str("&work_id=");
        query.push_str(&crate::coord_tools::segment(id));
    }
    format!(
        "/admin/coord/rooms/{}/work/wait?{query}",
        crate::coord_tools::segment(room)
    )
}

pub(crate) async fn run(root: &Path, args: &[String]) -> Result<(), Error> {
    if args == ["--help"] {
        println!("{}", crate::cli_spec::usage::COORD_WORK_WATCH);
        return Ok(());
    }
    let (room, options) = parse_args(args)?;
    let config_path = if root == crate::host_platform::config_dir() {
        crate::host_platform::config_path()
    } else {
        root.join("config.toml")
    };
    let request_timeout = Duration::from_secs_f64(options.timeout_seconds + 10.0);
    let json_mode = operator_output::json_requested();
    let mut cursor = options.since;

    loop {
        let path = build_wait_path(
            &room,
            &cursor,
            options.timeout_seconds,
            options.limit,
            options.work_id.as_deref(),
        );
        let response = tokio::select! {
            biased;
            _ = tokio::signal::ctrl_c() => {
                return Ok(());
            }
            result = crate::native_client::admin(
                &config_path,
                &path,
                hyper::Method::GET,
                Value::Null,
                request_timeout,
            ) => result,
        };
        let page = match response {
            Ok(page) => page,
            Err(error) => {
                return Err(format!(
                    "Coord work watch for room '{room}' stopped ({error}). Resume without skipping changes: safeyolo coord work watch {room} --since {cursor}"
                )
                .into());
            }
        };
        let next_cursor = page["next_cursor"].as_i64().ok_or_else(|| {
            format!(
                "Coord work watch for room '{room}' received an invalid response without next_cursor. Retry: safeyolo coord work watch {room} --since {cursor}"
            )
        })?;
        let events = page["events"].as_array().ok_or_else(|| {
            format!(
                "Coord work watch for room '{room}' received an invalid response without events. Retry: safeyolo coord work watch {room} --since {cursor}"
            )
        })?;

        if options.once {
            if json_mode {
                operator_output::json(&page)?;
            } else if events.is_empty() {
                println!("No new work changes in {room} (next_cursor={next_cursor}).");
            } else {
                let mut stdout = io::stdout().lock();
                for event in events {
                    writeln!(stdout, "{}", format_event_line(event))?;
                }
                stdout.flush()?;
            }
            return Ok(());
        }

        if !events.is_empty() {
            let mut stdout = io::stdout().lock();
            for event in events {
                if json_mode {
                    writeln!(stdout, "{}", serde_json::to_string(event)?)?;
                } else {
                    writeln!(stdout, "{}", format_event_line(event))?;
                }
            }
            stdout.flush()?;
        }
        cursor = next_cursor.to_string();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_and_rejects_invalid_watch_options() {
        let (room, opts) = parse_args(&[
            "backlog".into(),
            "--since".into(),
            "42".into(),
            "--work-id".into(),
            "work-abc".into(),
            "--timeout".into(),
            "15".into(),
            "--limit".into(),
            "25".into(),
            "--once".into(),
        ])
        .unwrap();
        assert_eq!(room, "backlog");
        assert_eq!(opts.since, "42");
        assert_eq!(opts.work_id.as_deref(), Some("work-abc"));
        assert_eq!(opts.timeout_seconds, 15.0);
        assert_eq!(opts.limit, 25);
        assert!(opts.once);

        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["backlog".into(), "--since".into(), "-1".into()]).is_err());
        assert!(parse_args(&["backlog".into(), "--timeout".into(), "61".into()]).is_err());
        assert!(parse_args(&["backlog".into(), "--limit".into(), "0".into()]).is_err());
        assert!(parse_args(&["backlog".into(), "--unknown".into(), "x".into()]).is_err());
    }
}
