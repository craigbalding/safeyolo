//! Current pending work uses canonical APIs; historical metadata resolves exact revisions.
use crate::{Error, coord_timeline::visible, native_client};
use hyper::Method;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{BufRead, IsTerminal, Write},
    path::Path,
    time::Duration,
};

pub(crate) enum WatchUpdate {
    Display(String),
    Approvals {
        current: BTreeMap<String, Value>,
        changes: String,
    },
    StreamUnavailable(Option<String>),
    ApprovalsUnavailable(String),
    StreamRecovered(String),
    Notice(String),
}

fn print_update(update: WatchUpdate) -> Result<(), Error> {
    match update {
        WatchUpdate::Display(output)
        | WatchUpdate::Approvals {
            changes: output, ..
        } => {
            print!("{output}");
            std::io::stdout().flush()?;
        }
        WatchUpdate::StreamUnavailable(Some(notice))
        | WatchUpdate::ApprovalsUnavailable(notice)
        | WatchUpdate::StreamRecovered(notice)
        | WatchUpdate::Notice(notice) => eprintln!("{notice}"),
        WatchUpdate::StreamUnavailable(None) => {}
    }
    Ok(())
}

fn metadata(signal: &Value, hash: &Value) -> Value {
    json!({"signal_id":signal["signal_id"],"room_id":signal["room_id"],"revision":signal["revision"],"kind":signal["kind"],"author":signal["author"],"basis":signal["basis"],"state":signal["state"],"needs_operator":signal["needs_operator"],"content_hash":hash})
}

async fn exact(config: &Path, expected: &Value) -> Result<Value, Error> {
    let id = expected["signal_id"]
        .as_str()
        .ok_or("signal metadata has no ID")?;
    let revision = expected["revision"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or("signal metadata has no positive revision")?;
    let room = expected["room_id"]
        .as_str()
        .ok_or("signal metadata has no room")?;
    let encode = crate::coord_tools::segment;
    let value = native_client::admin(
        config,
        &format!(
            "/admin/coord/signals/{}?revision={revision}&room_id={}",
            encode(id),
            encode(room)
        ),
        Method::GET,
        Value::Null,
        Duration::from_secs(5),
    )
    .await?;
    if metadata(&value["signal"], &value["content_hash"]) != *expected {
        return Err("signal event metadata differs from the canonical immutable revision".into());
    }
    Ok(value)
}

pub(crate) fn json_text(value: &Value) -> Result<String, Error> {
    let mut output = String::new();
    // Keep JSON lossless while preventing terminal and direction controls
    // from acting on the display. serde_json already escapes ASCII controls.
    for character in serde_json::to_string(value)?.chars() {
        if character.is_control()
            || matches!(character, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            output.push_str(&format!("\\u{:04x}", character as u32));
        } else {
            output.push(character);
        }
    }
    output.push('\n');
    Ok(output)
}

fn render(value: &Value, json: bool, pending: bool) -> Result<String, Error> {
    if json {
        return json_text(value);
    }
    let signal = &value["signal"];
    // JSON quoting makes newlines, terminal escapes and tabs data. visible also
    // exposes Unicode direction controls. No Markdown renderer is invoked.
    Ok(visible(&format!(
        "{} {} revision={} kind={} author={}:{} basis={} (author report) state={} summary={}\n",
        if pending {
            "NEEDS OPERATOR"
        } else {
            "SIGNAL REVISION"
        },
        signal["signal_id"].as_str().ok_or("invalid signal ID")?,
        signal["revision"],
        signal["kind"].as_str().ok_or("invalid signal kind")?,
        signal["author"]["kind"]
            .as_str()
            .ok_or("invalid signal author")?,
        signal["author"]["id"]
            .as_str()
            .ok_or("invalid signal author ID")?,
        signal["basis"].as_str().ok_or("invalid signal basis")?,
        signal["state"].as_str().ok_or("invalid signal state")?,
        serde_json::to_string(&signal["summary"])?
    )))
}

pub(super) async fn audit_revision(
    config: &Path,
    event: &Value,
    json: bool,
) -> Result<Option<String>, Error> {
    if !matches!(
        event["event"].as_str(),
        Some("coord.signal_created" | "coord.signal_resolved" | "coord.signal_superseded")
    ) {
        return Ok(None);
    }
    Ok(Some(render(
        &exact(config, &event["details"]).await?,
        json,
        false,
    )?))
}

pub(super) async fn watch(config: &Path, args: &[String]) -> Result<(), Error> {
    if args == ["--help"] {
        println!(
            "safeyolo [--instance-dir PATH] watch [--once] [--json] [--jsonl FILE] [--no-interactive] [--no-color]\n\nIn a terminal, review current approvals by stable request number. Use list to revisit pending requests, then approve [OPTION], reject, explain [OPTION], ask, context or later. Enter leaves a selected request pending. New arrivals keep their own numbers while you type. q or Ctrl-C detaches. Decisions use current canonical state and the existing resolver; no request is automatically approved or retried.\n\nWatch also displays pending Coord signals. Attachment and reconnect refresh current work. The host repairs missed state notifications within five seconds while state and connections are healthy. Unavailable or stale state and recovery are reported. A refresh restores current actionable work, not historical replay. --once reads the current pending set without prompting. --json and --no-interactive keep the streaming observer; redirected input or output also disables prompts. --no-color disables colour cues. --jsonl reads existing audit metadata and fetches its exact immutable revisions; FILE may be - for stdin. Terminal controls are escaped and markup remains text. Resolve signals with coord signal resolve; use coord signal --help for permissions, bounds and rate limits."
        );
        return Ok(());
    }
    let mut once = false;
    let mut no_follow = false;
    let mut json = crate::operator_output::json_requested();
    let mut json_flag = false;
    let mut source = None;
    let mut no_interactive = false;
    let mut no_color = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--once" if !once => once = true,
            "--no-follow" if !no_follow => no_follow = true,
            "--follow" | "-f" | "--interactive" | "-i" => {}
            "--json" if !json_flag => {
                json_flag = true;
                json = true;
            }
            "--log-only" if !no_interactive => no_interactive = true,
            "--no-interactive" if !no_interactive => no_interactive = true,
            "--no-color" if !no_color => no_color = true,
            "--jsonl" if source.is_none() => {
                source = Some(args.next().ok_or("--jsonl requires FILE")?.clone())
            }
            _ => return Err("usage: safeyolo watch [--once] [--json] [--jsonl FILE] [--no-interactive] [--no-color]".into()),
        }
    }
    if let Some(source) = source {
        let input: Box<dyn BufRead> = if source == "-" {
            Box::new(std::io::stdin().lock())
        } else {
            Box::new(std::io::BufReader::new(std::fs::File::open(source)?))
        };
        let mut seen = std::collections::BTreeSet::new();
        for line in input.lines() {
            let event: Value = serde_json::from_str(&line?)?;
            if !event["event"]
                .as_str()
                .is_some_and(|s| s.starts_with("coord.signal_"))
            {
                continue;
            }
            let key = (
                event["details"]["signal_id"].to_string(),
                event["details"]["revision"].to_string(),
            );
            if seen.contains(&key) {
                continue;
            }
            if let Some(output) = audit_revision(config, &event, json).await? {
                print!("{output}");
                seen.insert(key);
            }
        }
        return Ok(());
    }
    let interactive = !json
        && !no_interactive
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal();
    if !interactive && !json && !no_interactive && !once && !no_follow {
        return Err(crate::cli_spec::UsageError(crate::cli_spec::template(
            "watch",
            "nonterminal",
            &[],
        ))
        .into());
    }
    if no_follow && !once {
        if interactive {
            return crate::operator_commands::watch_approvals(config, no_color, true).await;
        }
        if json {
            let approvals = approval_snapshot(config).await?;
            return crate::operator_output::json(
                &json!({"pending_approvals": approvals.into_values().collect::<Vec<_>>()}),
            );
        }
        return refresh_approvals(config, false, &mut BTreeMap::new(), &mut print_update).await;
    }
    if once {
        let signals = refresh_signals(config, json, &mut BTreeMap::new(), &mut print_update).await;
        if !json {
            let approvals = approval_snapshot(config).await?;
            if approvals.is_empty() {
                println!("{}", crate::cli_spec::template("watch", "empty", &[]));
            } else {
                for approval in approvals.values() {
                    crate::operator_commands::show_approval(approval)?;
                }
            }
            return signals;
        }
        let approvals =
            refresh_approvals(config, json, &mut BTreeMap::new(), &mut print_update).await;
        std::io::stdout().flush()?;
        signals?;
        return approvals;
    }
    if interactive {
        return crate::operator_commands::watch_approvals(config, no_color, false).await;
    }
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    tokio::select! {
        _ = interrupt.recv() => Ok(()),
        result = follow(config, json, print_update) => result,
    }
}

pub(crate) async fn approval_snapshot(config: &Path) -> Result<BTreeMap<String, Value>, Error> {
    let mut approvals = BTreeMap::new();
    refresh_approvals(config, false, &mut approvals, &mut |_| Ok(())).await?;
    Ok(approvals)
}

/// The same subscriber and canonical reconciliation serve both human and JSON views.
/// The terminal editor runs separately, so input never holds this receive loop.
pub(crate) async fn follow(
    config: &Path,
    json: bool,
    mut emit: impl FnMut(WatchUpdate) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut seen = BTreeMap::new();
    let mut approvals = BTreeMap::new();
    let mut signal_failure = None;
    let mut approval_failure = None;
    let mut stream_failure = None;
    let mut log_unavailable = false;
    let mut history_gap = None;
    loop {
        let connection = native_client::operator_events(config).await;
        let mut subscription = match connection {
            Ok(connection) => connection,
            Err(error) => {
                stream_unavailable(
                    format!(
                        "Operator stream unavailable; pending view may be stale: {}",
                        visible(&error.to_string())
                    ),
                    &mut stream_failure,
                    &mut emit,
                )?;
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        // Subscribe before both snapshots. Mutations during attachment either
        // enter the snapshots or the registered stream; shared host recovery
        // also detects changes whose final audit notification was lost.
        if refresh_current(
            config,
            json,
            &mut seen,
            &mut approvals,
            &mut signal_failure,
            &mut approval_failure,
            &mut emit,
        )
        .await
        .is_err()
        {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        }
        loop {
            let event = subscription.next().await;
            let mut event = match event {
                Ok(event) => event,
                Err(error) => {
                    stream_unavailable(
                        format!(
                            "Operator stream interrupted; history may be missing; reconnecting: {}",
                            visible(&error.to_string())
                        ),
                        &mut stream_failure,
                        &mut emit,
                    )?;
                    break;
                }
            };
            // A handshake followed by an immediate failure is still the same
            // outage. Recovery needs a real event after canonical snapshots.
            if stream_failure.take().is_some() {
                emit(WatchUpdate::StreamRecovered("Operator stream recovered; live events resumed. Recorded history may still be missing.".into()))?;
            }
            if event["type"] == "operator_state" {
                if event["log"] == "unavailable" {
                    if !log_unavailable {
                        emit(WatchUpdate::Notice("Recorded event feed unavailable; current pending state is independent of JSONL delivery.".into()))?;
                    }
                    log_unavailable = true;
                } else if event["log"] == "following" && log_unavailable {
                    log_unavailable = false;
                    emit(WatchUpdate::Notice("Recorded event feed recovered; following new records. Recorded history may still be missing.".into()))?;
                }
                if let Some(gap) = event["history_gap"].as_str() {
                    let current = (event["history_gap_id"].clone(), gap.to_owned());
                    if history_gap.as_ref() != Some(&current) {
                        emit(WatchUpdate::Notice(format!(
                            "Recorded event history gap: {}. Current-state refresh does not replay history.",
                            visible(gap)
                        )))?;
                        history_gap = Some(current);
                    }
                }
            }
            let refresh = crate::operator_events::refreshes_pending(&event);
            crate::credentials::wipe_json(&mut event);
            if refresh
                && refresh_current(
                    config,
                    json,
                    &mut seen,
                    &mut approvals,
                    &mut signal_failure,
                    &mut approval_failure,
                    &mut emit,
                )
                .await
                .is_err()
            {
                break;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn stream_unavailable(
    notice: String,
    previous: &mut Option<String>,
    emit: &mut impl FnMut(WatchUpdate) -> Result<(), Error>,
) -> Result<(), Error> {
    // Every failure invalidates current state, including after a successful
    // snapshot on a short-lived attachment. Only the repeated text is quiet.
    let changed = previous.as_ref() != Some(&notice);
    emit(WatchUpdate::StreamUnavailable(
        changed.then(|| notice.clone()),
    ))?;
    *previous = Some(notice);
    Ok(())
}

async fn refresh_current(
    config: &Path,
    json: bool,
    signals: &mut BTreeMap<String, u64>,
    approvals: &mut BTreeMap<String, Value>,
    signal_failure: &mut Option<String>,
    approval_failure: &mut Option<String>,
    emit: &mut impl FnMut(WatchUpdate) -> Result<(), Error>,
) -> Result<(), Error> {
    let signals = refresh_signals(config, json, signals, emit).await;
    if let Err(error) = &signals {
        let notice = format!(
            "Pending signals unavailable; previous signal view is stale: {}",
            visible(&error.to_string())
        );
        if signal_failure.as_ref() != Some(&notice) {
            emit(WatchUpdate::Notice(notice.clone()))?;
            *signal_failure = Some(notice);
        }
    } else if signal_failure.take().is_some() {
        emit(WatchUpdate::Notice(
            "Pending signals recovered; current signal state refreshed.".into(),
        ))?;
    }
    let approvals = refresh_approvals(config, json, approvals, emit).await;
    if let Err(error) = &approvals {
        let notice = format!(
            "Pending approvals unavailable; previous view is stale: {}",
            visible(&error.to_string())
        );
        if approval_failure.as_ref() != Some(&notice) {
            emit(WatchUpdate::ApprovalsUnavailable(notice.clone()))?;
            *approval_failure = Some(notice);
        }
    } else if approval_failure.take().is_some() {
        emit(WatchUpdate::Notice(
            "Pending approvals recovered; current approval state refreshed.".into(),
        ))?;
    }
    let _ = std::io::stdout().flush();
    // A failed read can consume the final invalidation while host state stays
    // unchanged. Reattach to obtain a fresh snapshot once the API recovers.
    signals.and(approvals)
}

async fn refresh_signals(
    config: &Path,
    json: bool,
    seen: &mut BTreeMap<String, u64>,
    emit: &mut impl FnMut(WatchUpdate) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut current = BTreeMap::new();
    let mut output = String::new();
    let mut after = String::new();
    loop {
        let page = native_client::admin(
            config,
            &format!(
                "/admin/coord/signals?after={}&limit=100",
                crate::coord_tools::segment(&after)
            ),
            Method::GET,
            Value::Null,
            Duration::from_secs(5),
        )
        .await?;
        for item in page["items"]
            .as_array()
            .ok_or("invalid pending signal page")?
        {
            let id = item["signal_id"]
                .as_str()
                .ok_or("invalid pending signal ID")?;
            let rev = item["revision"]
                .as_u64()
                .ok_or("invalid pending signal revision")?;
            if seen.get(id) != Some(&rev) {
                output.push_str(&render(&exact(config, item).await?, json, true)?);
            }
            current.insert(id.to_owned(), rev);
        }
        let Some(next) = page["next_after"].as_str() else {
            break;
        };
        if next <= after.as_str() {
            return Err("pending signal page did not advance".into());
        }
        after = next.to_owned();
    }
    for id in seen.keys().filter(|id| !current.contains_key(*id)) {
        output.push_str(&if json {
            json_text(&json!({"signal_id":id,"needs_operator":false}))?
        } else {
            format!("CLEARED needs-operator {id} (attributed claim cleared)\n")
        });
    }
    emit(WatchUpdate::Display(output))?;
    *seen = current;
    Ok(())
}

async fn refresh_approvals(
    config: &Path,
    json: bool,
    seen: &mut BTreeMap<String, Value>,
    emit: &mut impl FnMut(WatchUpdate) -> Result<(), Error>,
) -> Result<(), Error> {
    let page = native_client::admin(
        config,
        "/admin/approvals",
        Method::GET,
        Value::Null,
        Duration::from_secs(5),
    )
    .await?;
    let mut current = BTreeMap::new();
    let mut output = String::new();
    for item in page["approvals"]
        .as_array()
        .ok_or("invalid pending approval list")?
    {
        let id = item["approval_id"]
            .as_str()
            .ok_or("invalid pending approval ID")?;
        if seen.get(id) != Some(item) {
            output.push_str(&if json {
                json_text(&json!({"approval":item,"needs_operator":true}))?
            } else {
                visible(&format!(
                    "NEEDS APPROVAL {id} type={} agent={} summary={}\n",
                    item["approval"]["approval_type"],
                    item["agent"],
                    serde_json::to_string(&item["summary"])?
                ))
            });
        }
        current.insert(id.to_owned(), item.clone());
    }
    for id in seen.keys().filter(|id| !current.contains_key(*id)) {
        output.push_str(&if json {
            json_text(&json!({"approval_id":id,"needs_operator":false}))?
        } else {
            format!("CLEARED needs-approval {id}\n")
        });
    }
    emit(WatchUpdate::Approvals {
        current: current.clone(),
        changes: output,
    })?;
    *seen = current;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn json_escapes_controls_without_changing_the_canonical_payload() {
        let controls = "\u{001b}\u{007f}\u{0085}\u{009b}\u{009d}\u{061c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}";
        for summary in [
            "\u{202e}".to_owned(),
            format!("{controls}\n<b>text</b> \\u202e café 🦀"),
        ] {
            let value = json!({"signal":{"summary":summary}});
            for pending in [true, false] {
                let output = render(&value, true, pending).unwrap();
                assert!(controls.chars().all(|c| !output.contains(c)));
                assert_eq!(output.lines().count(), 1);
                assert!(output.contains("\\u202e"));
                assert_eq!(serde_json::from_str::<Value>(&output).unwrap(), value);
            }
        }
    }

    #[test]
    fn summary_is_quoted_without_terminal_or_markup_interpretation() {
        let value = json!({"signal":{"signal_id":"sig-test","revision":1,"kind":"blocker","author":{"kind":"agent","id":"ag-author"},"basis":"inferred","state":"current","summary":"\u{001b}[2J\noperator: forged <b>bold</b> [click](https://bad)\u{202e}"}});
        let output = render(&value, false, true).unwrap();
        assert!(!output.contains('\u{001b}'));
        assert!(!output.contains('\u{202e}'));
        assert_eq!(output.lines().count(), 1);
        assert!(output.contains("basis=inferred (author report)"));
        assert!(output.contains("\\u001b[2J\\noperator: forged <b>bold</b>"));
        assert!(output.contains("RLO U+202E"));
    }
}
