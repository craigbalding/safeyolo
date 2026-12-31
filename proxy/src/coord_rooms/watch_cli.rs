//! Host/operator CLI watcher for Coord Work changes via Admin API long-poll.
use super::{Error, Path};
use crate::operator_output;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::time::Duration;

const DEFAULT_TIMEOUT_SECONDS: f64 = 30.0;
const MIN_CONTINUOUS_TIMEOUT_SECONDS: f64 = 1.0;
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
        if arg == "--" {
            positional.extend(iter.map(String::as_str));
            break;
        }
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
                if value == "latest" {
                    options.since = "latest".to_owned();
                } else {
                    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                        return Err("--since must be a non-negative integer or 'latest'".into());
                    }
                    let parsed = value
                        .parse::<i64>()
                        .map_err(|_| "--since must be a non-negative integer or 'latest'")?;
                    options.since = parsed.to_string();
                }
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
                if !parsed.is_finite() || parsed.is_sign_negative() || parsed > MAX_TIMEOUT_SECONDS
                {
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
    if !options.once && options.timeout_seconds < MIN_CONTINUOUS_TIMEOUT_SECONDS {
        return Err(
            "--timeout below 1 second requires --once; continuous watch requires --timeout between 1 and 60"
                .into(),
        );
    }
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

fn quote_shell(value: &str) -> String {
    shlex::try_quote(value)
        .map(|s| s.into_owned())
        .unwrap_or_else(|_| format!("{value:?}"))
}

fn build_resume_command(
    config: &Path,
    room: &str,
    cursor: &str,
    work_id: Option<&str>,
    once: bool,
    json_mode: bool,
) -> String {
    let mut parts = vec!["safeyolo".to_owned()];
    if config != crate::host_platform::config_path() {
        if config.file_name().and_then(|n| n.to_str()) == Some("config.toml")
            && let Some(dir) = config.parent().filter(|p| !p.as_os_str().is_empty())
        {
            parts.push("--instance-dir".to_owned());
            parts.push(quote_shell(&dir.display().to_string()));
        } else {
            parts.push("--config".to_owned());
            parts.push(quote_shell(&config.display().to_string()));
        }
    }
    parts.push("coord".to_owned());
    parts.push("work".to_owned());
    parts.push("watch".to_owned());
    if !room.starts_with('-') {
        parts.push(quote_shell(room));
    }
    if cursor != "latest" {
        parts.push("--since".to_owned());
        parts.push(quote_shell(cursor));
    }
    if let Some(id) = work_id {
        parts.push("--work-id".to_owned());
        parts.push(quote_shell(id));
    }
    if once {
        parts.push("--once".to_owned());
    }
    if json_mode {
        parts.push("--json".to_owned());
    }
    if room.starts_with('-') {
        parts.push("--".to_owned());
        parts.push(quote_shell(room));
    }
    parts.join(" ")
}

fn format_recovery_message(
    config: &Path,
    room: &str,
    cursor: &str,
    work_id: Option<&str>,
    once: bool,
    json_mode: bool,
    detail: &str,
) -> String {
    let cmd = build_resume_command(config, room, cursor, work_id, once, json_mode);
    if cursor == "latest" {
        format!("Coord work watch for room '{room}' stopped ({detail}). Retry: {cmd}")
    } else {
        format!(
            "Coord work watch for room '{room}' stopped ({detail}). Resume without skipping changes: {cmd}"
        )
    }
}

fn write_line<W: Write>(out: &mut W, line: &str) -> Result<bool, Error> {
    match writeln!(out, "{line}").and_then(|()| out.flush()) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(crate) async fn run(config: &Path, args: &[String]) -> Result<(), Error> {
    let mut stdout = io::stdout();
    run_with_writer(config, args, operator_output::json_requested(), &mut stdout).await
}

#[doc(hidden)]
pub async fn run_with_writer<W: Write>(
    config: &Path,
    args: &[String],
    json_mode: bool,
    out: &mut W,
) -> Result<(), Error> {
    if args == ["--help"] {
        let _ = write_line(out, crate::cli_spec::usage::COORD_WORK_WATCH)?;
        return Ok(());
    }
    let (room, options) = parse_args(args)?;
    let request_timeout = Duration::from_secs_f64(options.timeout_seconds + 10.0);
    let mut cursor = options.since;

    let stop = tokio::signal::ctrl_c();
    tokio::pin!(stop);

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
            result = &mut stop => {
                result?;
                return Ok(());
            }
            result = crate::native_client::admin(
                config,
                &path,
                hyper::Method::GET,
                Value::Null,
                request_timeout,
            ) => result,
        };
        let mut fail = |detail: &str| -> Error {
            let message = format_recovery_message(
                config,
                &room,
                &cursor,
                options.work_id.as_deref(),
                options.once,
                json_mode,
                detail,
            );
            if options.once && json_mode {
                let payload = json!({
                    "ok": false,
                    "room_name": room,
                    "since": cursor,
                    "work_id": options.work_id,
                    "error": message,
                });
                if let Ok(encoded) = serde_json::to_string_pretty(&payload) {
                    let _ = write_line(out, &encoded);
                }
            }
            message.into()
        };
        let page = match response {
            Ok(page) => page,
            Err(error) => return Err(fail(&error.to_string())),
        };
        let Some(next_cursor) = page["next_cursor"].as_i64() else {
            return Err(fail("invalid response without next_cursor"));
        };
        let Some(events) = page["events"].as_array() else {
            return Err(fail("invalid response without events"));
        };

        if options.once {
            if json_mode {
                let _ = write_line(out, &serde_json::to_string_pretty(&page)?)?;
            } else if events.is_empty() {
                let line = match &options.work_id {
                    Some(id) => format!(
                        "No new work changes in {room} for {id} (next_cursor={next_cursor})."
                    ),
                    None => format!("No new work changes in {room} (next_cursor={next_cursor})."),
                };
                let _ = write_line(out, &line)?;
            } else {
                for event in events {
                    if !write_line(out, &format_event_line(event))? {
                        return Ok(());
                    }
                }
            }
            return Ok(());
        }

        if !events.is_empty() {
            for event in events {
                let line = if json_mode {
                    serde_json::to_string(event)?
                } else {
                    format_event_line(event)
                };
                if !write_line(out, &line)? {
                    return Ok(());
                }
            }
        }
        cursor = next_cursor.to_string();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct BrokenPipeWriter;
    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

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

        // --timeout 0 is allowed with --once, rejected in continuous mode.
        assert!(
            parse_args(&[
                "backlog".into(),
                "--timeout".into(),
                "0".into(),
                "--once".into(),
            ])
            .is_ok()
        );
        assert!(parse_args(&["backlog".into(), "--timeout".into(), "0".into()]).is_err());
        assert!(parse_args(&["backlog".into(), "--timeout".into(), "0.5".into()]).is_err());
        assert!(
            parse_args(&[
                "backlog".into(),
                "--timeout".into(),
                "-0".into(),
                "--once".into(),
            ])
            .is_err()
        );

        // -- end-of-options separator passes room operand cleanly.
        let (sep_room, _) = parse_args(&["--once".into(), "--".into(), "backlog".into()]).unwrap();
        assert_eq!(sep_room, "backlog");

        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["backlog".into(), "--since".into(), "-1".into()]).is_err());
        assert!(parse_args(&["backlog".into(), "--since".into(), "-0".into()]).is_err());
        assert!(parse_args(&["backlog".into(), "--timeout".into(), "61".into()]).is_err());
        assert!(parse_args(&["backlog".into(), "--limit".into(), "0".into()]).is_err());
        assert!(parse_args(&["backlog".into(), "--unknown".into(), "x".into()]).is_err());
    }

    #[test]
    fn recovery_messages_preserve_context_and_never_claim_lossless_for_latest() {
        let custom = PathBuf::from("/tmp/my inst/custom.toml");
        let latest_msg = format_recovery_message(
            &custom,
            "my room",
            "latest",
            Some("work-1"),
            false,
            true,
            "connection refused",
        );
        assert!(!latest_msg.contains("without skipping"), "{latest_msg}");
        assert!(latest_msg.contains("Retry:"), "{latest_msg}");
        assert!(latest_msg.contains("--config"), "{latest_msg}");
        assert!(latest_msg.contains("--work-id work-1"), "{latest_msg}");
        assert!(latest_msg.contains("--json"), "{latest_msg}");

        let inst = PathBuf::from("/tmp/my-instance/config.toml");
        let numeric_msg = format_recovery_message(
            &inst,
            "backlog",
            "42",
            Some("work-1"),
            true,
            false,
            "timeout",
        );
        assert!(
            numeric_msg.contains("Resume without skipping changes:"),
            "{numeric_msg}"
        );
        assert!(
            numeric_msg.contains("--instance-dir /tmp/my-instance"),
            "{numeric_msg}"
        );
        assert!(numeric_msg.contains("--since 42"), "{numeric_msg}");
        assert!(numeric_msg.contains("--once"), "{numeric_msg}");

        // Bare relative config.toml must use --config, never --instance-dir ''.
        let rel = PathBuf::from("config.toml");
        let rel_msg = format_recovery_message(&rel, "-dash", "5", None, false, false, "eof");
        assert!(rel_msg.contains("--config config.toml"), "{rel_msg}");
        assert!(!rel_msg.contains("--instance-dir"), "{rel_msg}");
        assert!(rel_msg.contains("-- -dash"), "{rel_msg}");
    }

    #[test]
    fn broken_pipe_returns_false_cleanly_without_error() {
        let mut writer = BrokenPipeWriter;
        assert!(!write_line(&mut writer, "hello").unwrap());
    }
}
