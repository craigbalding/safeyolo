//! Content-free launcher and harness observations retained for offline diagnosis.
use crate::{Error, guest_commands};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const FILE: &str = ".safeyolo-client-events.json";
const LIMIT: usize = 128;

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Stage {
    SetupFailed,
    TokenUnavailable,
    AuthorizationMissing,
    AuthConflict,
    SetupComplete,
    ExecFailed,
    TurnStarted,
    Retrying,
    Completed,
    Failed,
    Interrupted,
    ProcessExited,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Auth {
    HostVault,
    ClientManaged,
    Unknown,
}

#[derive(Clone, Serialize, Deserialize)]
struct Event {
    run: String,
    launch: Option<String>,
    invocation: String,
    client: String,
    at_ms: i64,
    stage: Stage,
    auth: Auth,
    #[serde(skip_serializing_if = "Option::is_none")]
    backoff_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_exit: Option<ProcessExit>,
}

#[derive(Clone, Serialize, Deserialize)]
struct ProcessExit {
    code: Option<i32>,
    signal: Option<i32>,
}

#[derive(Default, Serialize, Deserialize)]
struct History {
    evicted: u64,
    events: VecDeque<Event>,
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit())
}

fn valid_launch(id: &str) -> bool {
    id.strip_prefix("launch-")
        .or_else(|| id.strip_prefix("invocation-"))
        .is_some_and(valid_id)
}

fn known_client(s: &str) -> bool {
    matches!(s, "codex" | "claude" | "pi")
}

fn read(dir: &Path) -> Result<Option<History>, Error> {
    let Some(value) = guest_commands::read_state_bounded(&dir.join(FILE), 65536)? else {
        return Ok(None);
    };
    let history: History = serde_json::from_value(value)?;
    if history.events.len() > LIMIT
        || !history.events.iter().all(|e| {
            valid_id(&e.run)
                && valid_id(&e.invocation)
                && e.launch.as_deref().is_none_or(valid_launch)
                && known_client(&e.client)
        })
    {
        return Err("invalid client observation".into());
    }
    Ok(Some(history))
}

pub(crate) struct Trace {
    dir: Option<PathBuf>,
    run: String,
    launch: Option<String>,
    invocation: String,
    client: String,
    pub(crate) auth: Auth,
}

impl Trace {
    pub(crate) fn new(
        dir: Option<PathBuf>,
        run: String,
        launch: Option<String>,
        id: Option<&str>,
        client: &str,
    ) -> Self {
        Self {
            dir,
            run,
            launch: launch.filter(|s| valid_launch(s)),
            invocation: id
                .and_then(|s| s.strip_prefix("invocation-"))
                .filter(|s| valid_id(s))
                .map(str::to_owned)
                .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string()),
            client: client.into(),
            auth: Auth::Unknown,
        }
    }

    pub(crate) fn guest(client: &str, id: Option<&str>) -> Self {
        let run = std::env::var("SAFEYOLO_HOST_GENERATION")
            .ok()
            .or_else(|| {
                guest_commands::read_state(Path::new("/safeyolo/host-launch-context.json"))
                    .ok()
                    .flatten()?["generation"]
                    .as_str()
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        Self::new(
            std::env::var_os("HOME").map(PathBuf::from),
            run,
            std::env::var("SAFEYOLO_CLIENT_LAUNCH_ID")
                .or_else(|_| std::env::var("SAFEYOLO_GUEST_LAUNCH_ID"))
                .ok(),
            id,
            client,
        )
    }

    pub(crate) fn event(&self, stage: Stage, backoff_ms: Option<u64>) {
        self.record_event(stage, backoff_ms, None);
    }

    pub(crate) fn record_process_exit(
        &self,
        code: Option<i32>,
        signal: Option<i32>,
        interrupted: bool,
    ) {
        let stage = if interrupted || signal.is_some() {
            Stage::Interrupted
        } else if code.is_some_and(|code| code != 0) {
            Stage::Failed
        } else {
            Stage::ProcessExited
        };
        self.record_event(stage, None, Some(ProcessExit { code, signal }));
    }

    fn record_event(
        &self,
        stage: Stage,
        backoff_ms: Option<u64>,
        process_exit: Option<ProcessExit>,
    ) {
        let Some(dir) = &self.dir else { return };
        if !valid_id(&self.run) || !known_client(&self.client) {
            return;
        }
        let save = || -> Result<(), Error> {
            // Guest writers only lock their guest-home history. Host writers use
            // the private agent directory. A failed observer cannot stop a turn.
            let lock = OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(dir.join(".safeyolo-client-events.lock"))?;
            if !lock.metadata()?.is_file() {
                return Err("invalid observation lock".into());
            }
            for _ in 0..4 {
                match lock.try_lock() {
                    Ok(()) => {
                        let mut history = read(dir)?.unwrap_or_default();
                        if history.events.len() == LIMIT {
                            history.events.pop_front();
                            history.evicted = history.evicted.saturating_add(1);
                        }
                        history.events.push_back(Event {
                            run: self.run.clone(),
                            launch: self.launch.clone(),
                            invocation: self.invocation.clone(),
                            client: self.client.clone(),
                            auth: self.auth,
                            at_ms: (time::OffsetDateTime::now_utc().unix_timestamp_nanos()
                                / 1_000_000) as i64,
                            stage,
                            backoff_ms,
                            process_exit,
                        });
                        return guest_commands::write_json(
                            &dir.join(FILE),
                            &serde_json::to_value(history)?,
                        );
                    }
                    Err(std::fs::TryLockError::WouldBlock) => {
                        std::thread::sleep(std::time::Duration::from_millis(2))
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            Err("observation lock busy".into())
        };
        if save().is_err() {
            eprintln!("SafeYolo: client observation unavailable");
        }
    }

    pub(crate) fn native_codex_event(&mut self, thread: Option<&str>, value: &Value) {
        use ring::digest::{Context, SHA256};
        let params = &value["params"];
        let Some(thread) = thread.filter(|s| Some(*s) == params["threadId"].as_str()) else {
            return;
        };
        let Some(turn) = params["turn"]["id"].as_str().or(params["turnId"].as_str()) else {
            return;
        };
        let stage = match value["method"].as_str() {
            Some("turn/started") => Stage::TurnStarted,
            Some("error") if params["willRetry"] == true => Stage::Retrying,
            Some("turn/completed") => match params["turn"]["status"].as_str() {
                Some("completed") => Stage::Completed,
                Some("interrupted") => Stage::Interrupted,
                Some("failed") => Stage::Failed,
                _ => return,
            },
            _ => return,
        };
        let mut digest = Context::new(&SHA256);
        digest.update(&(thread.len() as u64).to_be_bytes());
        digest.update(thread.as_bytes());
        digest.update(turn.as_bytes());
        self.invocation = crate::jobs::hex(&digest.finish().as_ref()[..16]);
        self.event(
            stage,
            params["retryAfterMs"]
                .as_u64()
                .filter(|_| matches!(stage, Stage::Retrying)),
        );
    }

    pub(crate) fn client_event(&self, value: &Value) -> bool {
        use Stage::*;
        let kind = value["type"].as_str().unwrap_or("");
        let stage = match (self.client.as_str(), kind) {
            ("codex", "turn.started") | ("pi", "agent_start") => TurnStarted,
            ("codex", "turn.failed") => Failed,
            ("codex", "turn.completed") => Completed,
            ("codex", "error")
                if value["message"].as_str().is_some_and(|s| {
                    s.starts_with("Reconnecting... ") || s.starts_with("Reconnecting… ")
                }) =>
            {
                Retrying
            }
            ("pi", "auto_retry_start") => Retrying,
            ("pi", "agent_end") if value["willRetry"] == true => return false,
            ("pi", "agent_end") => match value["messages"]
                .as_array()
                .and_then(|ms| ms.iter().rev().find(|m| m["role"] == "assistant"))
                .and_then(|m| m["stopReason"].as_str())
            {
                Some("aborted") => Interrupted,
                Some("error") => Failed,
                Some("stop" | "length" | "toolUse") => Completed,
                _ => return false,
            },
            ("claude", "system") if value["subtype"] == "init" => TurnStarted,
            ("claude", "result") if value["subtype"] == "success" && value["is_error"] == false => {
                Completed
            }
            ("claude", "result") => Failed,
            _ => return false,
        };
        self.event(
            stage,
            if kind == "auto_retry_start" {
                value["delayMs"].as_u64()
            } else {
                None
            },
        );
        matches!(stage, Completed | Failed | Interrupted)
    }
}

pub(crate) fn diagnose(dir: &Path, run: Option<&str>) -> Value {
    let source = |p: &Path| match read(p) {
        Ok(Some(history)) => {
            let (events, previous): (Vec<_>, Vec<_>) = history
                .events
                .into_iter()
                .map(|event| {
                    // The launcher selects this fixed service before token lookup.
                    // Client-managed configuration does not establish a route.
                    let route = match event.auth {
                        Auth::HostVault => format!("service:{}", event.client),
                        _ => "unknown".into(),
                    };
                    let mut value = json!(event);
                    value["provider_route"] = json!(route);
                    if value["process_exit"].is_object() {
                        value["client_terminal_receipt"] = json!("unavailable");
                    }
                    value
                })
                .partition(|event| run.is_none_or(|id| event["run"] == id));
            json!({
                "state": "retained", "evicted": history.evicted,
                "events": events, "previous_run_events": previous,
            })
        }
        Ok(None) => json!({"state":"unobserved"}),
        Err(_) => json!({"state":"unreadable"}),
    };
    json!({"run":run,"scope":if run.is_some() {"selected_run"} else {"retained_runs_current_unknown"},"guest":source(&dir.join("home")),"host_supervisor":source(dir)})
}

pub(crate) fn print(value: &Value) {
    println!(
        "  Client evidence is reported by the launcher or harness. Unreported network attempts, retries and client receipt are unknown."
    );
    if value["run"].is_null() {
        println!("  Current run unknown. Showing retained client events by recorded run.");
    }
    for source in ["guest", "host_supervisor"] {
        let h = &value[source];
        if h["state"] == "unreadable" {
            println!("  Client events ({source}) unreadable");
        }
        if h["evicted"].as_u64().unwrap_or(0) > 0 {
            println!(
                "  Client events ({source}) older records rotated: {}",
                h["evicted"]
            );
        }
        let current = value["run"].as_str();
        let retained = h["previous_run_events"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(h["events"].as_array().into_iter().flatten());
        for e in retained {
            let recorded = e["run"].as_str().unwrap_or("");
            let relation = match current {
                Some(id) if id == recorded => "current run",
                Some(_) => "previous run",
                None => "recorded run",
            };
            println!(
                "  Client {}  {}  {}  {}  auth={}  provider_route={}  run={} ({})  invocation={}  launch={}{}{}",
                source,
                crate::operator_output::timeline_time(&e["at_ms"]),
                e["client"].as_str().unwrap_or(""),
                e["stage"].as_str().unwrap_or(""),
                e["auth"].as_str().unwrap_or("unknown"),
                e["provider_route"].as_str().unwrap_or("unknown"),
                recorded,
                relation,
                e["invocation"].as_str().unwrap_or(""),
                e["launch"].as_str().unwrap_or("unknown"),
                e["backoff_ms"]
                    .as_u64()
                    .map(|n| format!("  backoff={n}ms"))
                    .unwrap_or_default(),
                e["process_exit"]
                    .as_object()
                    .map(|exit| format!(
                        "  local process exit={} signal={}  client terminal receipt unavailable",
                        exit["code"]
                            .as_i64()
                            .map_or_else(|| "unknown".into(), |n| n.to_string()),
                        exit["signal"]
                            .as_i64()
                            .map_or_else(|| "none".into(), |n| n.to_string())
                    ))
                    .unwrap_or_default()
            );
        }
    }
}
