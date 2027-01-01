//! Only current host observations can offer a service action. Neither the
//! symptom classifier nor a saved evidence file participates in this decision.
use super::{evidence::evidence, *};
use safeyolo_proxy::{host_commands, host_lifecycle};
use std::{fs, io::IsTerminal, os::unix::fs::DirBuilderExt, path::PathBuf, time::Duration};

pub(super) enum Action {
    Start,
    Restart(Value),
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum AdminFailure {
    Timeout,
    ConnectionRefused,
    MissingReadiness,
    InvalidReadiness,
    StaleReadiness,
    Authentication,
    IdentityMismatch,
    IdentityUnverified,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Offer {
    Start,
    Restart,
}

// The same closed set of gates applies at review and immediately before action.
// "None" for a restart includes missing, inaccessible and contradictory evidence.
fn offer(owned: bool, failure: Option<AdminFailure>, responsive: Option<bool>) -> Option<Offer> {
    use AdminFailure::*;
    let gate = match (owned, failure?, responsive) {
        (false, ConnectionRefused, None) => Offer::Start,
        (false, MissingReadiness, None) => Offer::Start,
        (true, ConnectionRefused, Some(false)) => Offer::Restart,
        (true, MissingReadiness, Some(false)) => Offer::Restart,
        (true, Timeout, Some(false)) => Offer::Restart,
        _ => return None,
    };
    Some(gate)
}

fn failure_kind(error: &Error, config: &safeyolo_proxy::Config) -> Option<AdminFailure> {
    config.admin_port?;
    if error
        .downcast_ref::<native_client::ApiError>()
        .is_some_and(|reply| reply.status == 401)
    {
        return Some(AdminFailure::Authentication);
    }
    if error.is::<tokio::time::error::Elapsed>() {
        return Some(AdminFailure::Timeout);
    }
    match error.downcast_ref::<std::io::Error>()?.kind() {
        std::io::ErrorKind::ConnectionRefused => Some(AdminFailure::ConnectionRefused),
        std::io::ErrorKind::NotFound
            if config.admin_port == Some(0)
                && config
                    .readiness_file
                    .try_exists()
                    .is_ok_and(|exists| !exists) =>
        {
            Some(AdminFailure::MissingReadiness)
        }
        _ => None,
    }
}

// The runtime ID in readiness changes at proxy start. The durable operator
// instance ID cannot identify the particular process answering Admin.
pub(super) async fn admin_identity(
    path: &Path,
    config: &safeyolo_proxy::Config,
    owned: Option<&Value>,
) -> Result<Value, (Option<AdminFailure>, String)> {
    use AdminFailure::*;
    let marker =
        safeyolo_proxy::guest_commands::read_state(&config.readiness_file).map_err(|_| {
            (
                Some(InvalidReadiness),
                "Cannot read proxy readiness.".to_owned(),
            )
        })?;
    if let Some(marker) = &marker {
        if marker["ready"] != true
            || marker["instance_id"].as_str().is_none_or(str::is_empty)
            || marker["pid"].as_u64().is_none_or(|pid| pid == 0)
            || (config.admin_port == Some(0)
                && !matches!(marker["admin_port"].as_u64(), Some(1..=65535)))
        {
            return Err((
                Some(InvalidReadiness),
                "Proxy readiness is incomplete.".into(),
            ));
        }
        if owned.is_some_and(|record| record["pid"] != marker["pid"]) {
            return Err((
                Some(StaleReadiness),
                "Readiness names a different PID from the owned proxy.".into(),
            ));
        }
        if let Some(port) = config.admin_port
            && port != 0
            && marker["admin_port"] != port
        {
            return Err((
                Some(StaleReadiness),
                "The saved Admin port differs from the proxy readiness record.".into(),
            ));
        }
    }
    let reply = native_client::admin(
        path,
        "/admin/runtime-identity",
        Method::GET,
        Value::Null,
        Duration::from_secs(5),
    )
    .await
    .map_err(|error| {
        let failure = failure_kind(&error, config);
        let message = match failure {
            Some(Authentication) => "Admin rejected authentication (HTTP 401).".into(),
            Some(MissingReadiness) => {
                "Dynamic Admin readiness is missing. A reload can briefly remove it.".into()
            }
            Some(Timeout) => "Admin did not reply before the deadline.".into(),
            _ => error.to_string(),
        };
        (failure, message)
    })?;
    if reply["state"] != "active" || reply["instance_id"].as_str().is_none_or(str::is_empty) {
        return Err((
            Some(IdentityUnverified),
            "Admin did not confirm an active runtime identity.".into(),
        ));
    }
    let Some(marker) = marker else {
        return Err((
            Some(IdentityUnverified),
            "Admin responded, but readiness is missing. Its runtime could not be matched to this instance.".into(),
        ));
    };
    if marker["instance_id"] != reply["instance_id"] {
        return Err((
            Some(IdentityMismatch),
            "Admin answered for a different runtime than the selected readiness record.".into(),
        ));
    }
    let mut reply = reply;
    if let Some(expected) = &config.reload_id {
        reply["listener_update_acknowledged"] = json!(marker["reload_id"] == expected.as_str());
    }
    Ok(reply)
}

pub(super) fn row(report: &Value, name: Check) -> &Value {
    report["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["id"] == name.id())
        .unwrap_or(&Value::Null)
}

/// A local HTTP response, even a denial, rules out a completely stalled proxy.
/// Never send a bearer token when Admin could not authenticate this instance.
pub(super) async fn listener_health(config: &safeyolo_proxy::Config) -> Value {
    let agents =
        futures_util::future::join_all(config.listeners.iter().map(|listener| async move {
            let reply = tokio::time::timeout(
                Duration::from_secs(2),
                native_client::probe_headers(&listener.socket_path),
            )
            .await;
            let (status, outcome) = match reply {
                Ok(Ok((response, _))) => (Some(response.status().as_u16()), "responded"),
                Err(_) => (None, "timeout"),
                Ok(Err(error)) => (None, probe_outcome(&error)),
            };
            json!({"agent":listener.agent_id,"probe_status":status,"probe_outcome":outcome})
        }))
        .await;
    let responsive = if agents.iter().any(|v| v["probe_status"].is_number()) {
        Some(true)
    } else if !agents.is_empty() && agents.iter().all(|v| v["probe_outcome"] == "timeout") {
        Some(false)
    } else {
        None
    };
    json!({"responsive":responsive,"agents":agents})
}

pub(super) fn diagnose(
    report: &mut Value,
    owned: Result<Option<Value>, Error>,
    failure: Option<AdminFailure>,
    command: &str,
) -> Option<Action> {
    let prerequisites = [
        Check::Config,
        Check::Policy,
        Check::Certificate,
        Check::Trust,
        Check::Tokens,
    ];
    let blocker = prerequisites
        .into_iter()
        .find(|name| row(report, *name)["status"] != "pass");
    let (finding, action) = if let Some(name) = blocker {
        (
            format!(
                "Resolve {} before changing services. {}",
                name.label(),
                text(&row(report, name)["next_action"])
            ),
            None,
        )
    } else if owned.is_err() {
        (
            "Proxy ownership is uncertain. Check the process record and selected configuration."
                .into(),
            None,
        )
    } else if !matches!(
        row(report, Check::Logs)["status"].as_str(),
        Some("pass" | "warn")
    ) {
        (text(&row(report, Check::Logs)["next_action"]), None)
    } else if failure.is_some() {
        let proxy = owned.ok().flatten();
        let responsive = row(report, Check::Pipeline)["details"]["responsive"].as_bool();
        match (offer(proxy.is_some(), failure, responsive), proxy) {
            (Some(Offer::Restart), Some(record)) => (
                "The owned proxy did not answer Admin or the local listener probes. A graceful restart will interrupt active requests.".into(),
                Some(Action::Restart(record)),
            ),
            (Some(Offer::Start), None) => (
                "No owned proxy or responsive Admin API was found. Start the proxy for this instance.".into(),
                Some(Action::Start),
            ),
            _ if matches!(failure, Some(AdminFailure::Authentication)) => (
                format!("Verify the selected instance with {command} status, then check its Admin port and token file. Authentication failure does not establish a proxy outage."),
                None,
            ),
            _ if matches!(failure, Some(AdminFailure::IdentityMismatch | AdminFailure::StaleReadiness | AdminFailure::InvalidReadiness | AdminFailure::IdentityUnverified)) => (
                format!("Admin identity is unverified. Compare {command} status with this instance's readiness record before changing services."),
                None,
            ),
            _ => (
                format!("Admin is unavailable, but a proxy-wide outage is unconfirmed. Inspect {command} status and the Admin readiness file before interrupting requests."),
                None,
            ),
        }
    } else if row(report, Check::Admin)["details"]["listener_update_acknowledged"] == false {
        (text(&row(report, Check::Admin)["next_action"]), None)
    } else if row(report, Check::Admin)["status"] != "pass" {
        (
            format!(
                "Admin health is uncertain. Inspect {command} diagnose and the local checks before restarting."
            ),
            None,
        )
    } else if row(report, Check::Pipeline)["status"] == "fail" {
        (
            format!(
                "Admin responded but a local request probe failed. Inspect {command} doctor --json for the affected listener and control."
            ),
            None,
        )
    } else if row(report, Check::Coord)["status"] == "fail" {
        (text(&row(report, Check::Coord)["next_action"]), None)
    } else if row(report, Check::Approvals)["status"] == "warn" {
        (
            format!(
                "Review pending decisions with {command} watch. A pending decision alone does not establish why a turn failed."
            ),
            None,
        )
    } else {
        (
            format!(
                "Local checks cannot confirm remote inference. For a stalled turn, run {command} agent diagnostics NAME and {command} logs --help."
            ),
            None,
        )
    };
    report["troubleshooting"] = json!({"finding":finding, "action":match &action {
        Some(Action::Start)=>Some("start"),Some(Action::Restart(_))=>Some("restart"),None=>None},
        "capture":format!("{command} doctor --capture DIRECTORY"),
        "review":action.as_ref().map(|_|format!("{command} doctor --recover"))});
    action
}

fn capture(directory: &Path, report: &Value) -> Result<(), Error> {
    fs::DirBuilder::new().mode(0o700).create(directory).map_err(|error|
        format!("Cannot create {} ({error}). Choose a new directory with an existing writable parent.",display_path(directory)))?;
    safeyolo_proxy::guest_commands::write_json(&directory.join("before.json"), &evidence(report))?;
    if !json_requested() {
        println!(
            "{}",
            cli_spec::template("doctor", "saved", &[("path", &display_path(directory))])
        );
    }
    Ok(())
}

type Inputs = [ring::digest::Digest; 2];

fn selected_inputs(path: &Path) -> Result<Inputs, Error> {
    use ring::digest::{SHA256, digest};
    use zeroize::Zeroizing;
    let source = Zeroizing::new(fs::read_to_string(path)?);
    let config = native_config::from_source(path, &source)?;
    let policy = config.policy_file.ok_or("Missing policy file")?;
    let policy = Zeroizing::new(fs::read(policy)?);
    Ok([digest(&SHA256, source.as_bytes()), digest(&SHA256, &policy)])
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Failure {
    ConfigurationChanged,
    ConfigurationUnavailable,
    ProbeChanged,
    StartRefused,
    LockUnavailable,
    OwnershipChanged,
    OwnershipUnverified,
    ShutdownFailed,
    ShutdownTimeout,
    PromptFailed,
    StartupFailed,
    VerificationFailed,
}

type Outcome = Result<(), (Failure, Error)>;

fn unchanged(path: &Path, inputs: &Inputs) -> Outcome {
    let now = selected_inputs(path).map_err(|e| (Failure::ConfigurationUnavailable, e))?;
    if now
        .iter()
        .zip(inputs)
        .any(|(a, b)| a.as_ref() != b.as_ref())
    {
        return Err((
            Failure::ConfigurationChanged,
            "The configuration or policy changed. Run Doctor again to review the saved settings."
                .into(),
        ));
    }
    Ok(())
}

async fn apply(path: &Path, action: &Action, inputs: &Inputs, force: bool) -> Outcome {
    use safeyolo_proxy::{host_lifecycle::service_process, host_platform};
    unchanged(path, inputs)?;
    let config = native_config::read(path).map_err(|e| (Failure::ConfigurationUnavailable, e))?;
    let owned = match action {
        Action::Start => None,
        Action::Restart(record) => Some(record),
    };
    let failure = admin_identity(path, &config, owned)
        .await
        .err()
        .and_then(|(failure, _)| failure);
    let (reviewed, responsive) = match action {
        Action::Start => (Offer::Start, None),
        Action::Restart(_) if failure.is_some() => (
            Offer::Restart,
            listener_health(&config).await["responsive"].as_bool(),
        ),
        Action::Restart(_) => (Offer::Restart, None),
    };
    if offer(reviewed == Offer::Restart, failure, responsive) != Some(reviewed) {
        return Err((
            Failure::ProbeChanged,
            "Admin or listener evidence changed during review. No service was changed.".into(),
        ));
    }
    safeyolo_proxy::host_root::refuse_root("start the proxy")
        .map_err(|e| (Failure::StartRefused, e))?;
    let root = host_platform::config_dir();
    let _lock = host_platform::try_lock_host_state(&root.join("data/proxy-start.lock"))
        .map_err(|e| (Failure::LockUnavailable, e.into()))?;
    if host_commands::owned_proxy()
        .map_err(|e| (Failure::OwnershipUnverified, e))?
        .as_ref()
        != owned
    {
        return Err((
            Failure::OwnershipChanged,
            "The proxy process changed. Run doctor again to review the current instance.".into(),
        ));
    }
    unchanged(path, inputs)?;
    if let Some(record) = owned {
        let stopped = service_process::stop_with_deadline(record, force, 5)
            .await
            .map_err(|e| (Failure::ShutdownFailed, e))?;
        if stopped == service_process::StopOutcome::TimedOut {
            return Err((
                Failure::ShutdownTimeout,
                "The proxy did not stop within five seconds.".into(),
            ));
        }
        // Settings can also change while waiting for the old proxy to exit.
        unchanged(path, inputs)?;
    }
    safeyolo_host_lifecycle::host_commands::launch_locked(
        &root,
        safeyolo_proxy::startup_timings::StartupTimings::new("launcher"),
        !force,
    )
    .await
    .map_err(|e| (Failure::StartupFailed, e))?;
    Ok(())
}

pub async fn run(path: &Path, options: &[String]) -> Result<i32, Error> {
    let mut recover = false;
    let mut directory = None;
    let mut symptom = None;
    let mut args = options.iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--recover" => recover = true,
            "--capture" => directory = Some(PathBuf::from(args.next().ok_or("Missing directory")?)),
            "--symptom" => symptom = Some(args.next().ok_or("Missing symptom")?),
            _ => return Err("Inspect doctor --help for supported options.".into()),
        }
    }
    let command = host_lifecycle::recovery_command()?;
    if recover
        && (json_requested()
            || !std::io::stdin().is_terminal()
            || !std::io::stdout().is_terminal()
            || !std::io::stderr().is_terminal())
    {
        return Err(format!("Recovery needs a terminal. Run {command} doctor --json to inspect the proposed action without changing services.").into());
    }
    // Bind approval to the settings that preceded the probes. A broken
    // configuration must still get its ordinary diagnostic report.
    let inputs = recover.then(|| selected_inputs(path));
    let (mut result, action) = report(path).await;
    result["audit"] = evidence::audit(&result, directory.is_some() || recover);
    let code = result["exit_code"].as_i64().unwrap_or(1) as i32;
    if let Some(input) = symptom {
        result["symptom"] = symptom::suggest(input, &command);
    }
    if !json_requested() {
        println!("{}", text(&result["troubleshooting"]["finding"]));
        if let Some(notice) = result["audit"]["notice"].as_str() {
            println!("{notice}");
        }
        for (condition, record) in result["audit"]["recorded_conditions"]
            .as_object()
            .into_iter()
            .flatten()
        {
            if condition == "policy_reload" {
                println!(
                    "Recorded a failed policy reload at {}. Compare the saved and active policy checks above.",
                    text(&record["ts"])
                );
            } else {
                println!(
                    "Recorded {condition} ({}) at {}. Check current resource use with {command} resources.",
                    text(&record["state"]),
                    text(&record["ts"])
                );
            }
        }
        if let Some(item) = result["audit"]["diagnoses"].as_array().and_then(|items| {
            items.iter().max_by_key(|item| {
                time::OffsetDateTime::parse(
                    item["ts"].as_str()?,
                    &time::format_description::well_known::Rfc3339,
                )
                .ok()
            })
        }) {
            let label = if item["id"] == "parent.407" {
                "parent CONNECT refusal (HTTP 407)".to_owned()
            } else if item["id"] == "parent.http_refusal" && item["hop_status"].is_number() {
                format!("parent CONNECT refusal (HTTP {})", item["hop_status"])
            } else {
                item["prepared_status"]
                    .as_u64()
                    .map_or_else(|| "request".to_owned(), |s| format!("HTTP {s}"))
            };
            println!(
                "Recorded {label} at {} for {} ({})\n  {}\n  {}",
                text(&item["ts"]),
                text(&item["agent"]),
                text(&item["request_id"]),
                text(&item["conclusion"]),
                text(&item["next"])
            );
            if item["stage"].is_string()
                && item["id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("coord."))
            {
                println!(
                    "  {}",
                    safeyolo_proxy::operator_views::publication_summary(item)
                );
            }
            if let (Some(stage), Some(category)) =
                (item["stage"].as_str(), item["category"].as_str())
            {
                let route = item["route"]
                    .as_str()
                    .map_or_else(String::new, |r| format!(" on the {r} route"));
                println!("  First failure at {stage} ({category}){route}");
            }
            if let Some(seconds) = item["retry_after_seconds"].as_u64() {
                println!(
                    "  The circuit reported a retry delay of {seconds}s at the time of this request."
                );
            }
            let run = item["sandbox_run_id"]
                .as_str()
                .map_or_else(String::new, |id| format!(" --sandbox-run {id}"));
            println!(
                "  Inspect the recorded request with {command} logs request {} --instance {} --runtime {} --agent {}{run} --lines 10000",
                text(&item["request_id"]),
                text(&item["instance_id"]),
                text(&item["runtime_id"]),
                text(&item["agent"])
            );
        }
        if symptom.is_some() {
            println!(
                "{}",
                cli_spec::template(
                    "doctor",
                    "symptom",
                    &[("next", &text(&result["symptom"]["next_action"]))]
                )
            );
        }
        if action.is_some() && !recover {
            println!(
                "{}",
                cli_spec::template("doctor", "offer", &[("command", &command)])
            );
        }
        if directory.is_none() && (!recover || action.is_none()) {
            println!(
                "{}",
                cli_spec::template("doctor", "capture", &[("command", &command)])
            );
        }
    }
    if let Some(dir) = &directory {
        capture(dir, &result)?;
        result["evidence_directory"] = json!(dir);
    }
    if json_requested() {
        safeyolo_proxy::operator_output::json(&result)?;
    }
    if !recover {
        return Ok(code);
    }
    let Some(action) = action else {
        println!("{}", cli_spec::template("doctor", "no_action", &[]));
        return Ok(code);
    };
    let inputs = inputs.expect("recovery selected")?;
    unchanged(path, &inputs).map_err(|(_, error)| error)?;
    review(path, &result, action, directory, &command, code, &inputs).await
}

async fn review(
    path: &Path,
    result: &Value,
    action: Action,
    directory: Option<PathBuf>,
    command: &str,
    code: i32,
    inputs: &Inputs,
) -> Result<i32, Error> {
    let dir = directory.clone().unwrap_or_else(|| {
        safeyolo_proxy::host_platform::config_dir()
            .join("logs")
            .join(format!("doctor-{}", uuid::Uuid::new_v4()))
    });
    let operation = text(&result["troubleshooting"]["action"]);
    println!(
        "{}",
        cli_spec::template(
            "doctor",
            "preview",
            &[
                ("path", &display_path(&dir)),
                (
                    "instance",
                    &display_path(&safeyolo_proxy::host_platform::config_dir())
                )
            ]
        )
    );
    if cli_spec::choose("doctor", "recover", &[("label", &operation)], None)?.as_deref()
        != Some("y")
    {
        println!("{}", cli_spec::template("doctor", "declined", &[]));
        return Ok(code);
    }
    if directory.is_none() {
        capture(&dir, result)?;
    }
    pending("the selected instance again before recovery");
    let mut outcome = apply(path, &action, inputs, false).await;
    let timed_out = matches!(outcome, Err((Failure::ShutdownTimeout, _)));
    let mut force_confirmed = None;
    if timed_out {
        // The first attempt has released the lifecycle lock. A second yes
        // authorizes only this same proxy and repeats all live checks.
        println!("{}", cli_spec::template("doctor", "force_warning", &[]));
        match cli_spec::choose("doctor", "force", &[], None) {
            Ok(choice) if choice.as_deref() == Some("y") => {
                force_confirmed = Some(true);
                pending("the selected instance again before forced restart");
                outcome = apply(path, &action, inputs, true).await;
            }
            Ok(_) => force_confirmed = Some(false),
            Err(error) => outcome = Err((Failure::PromptFailed, error)),
        }
    }
    let (mut after, _) = report(path).await;
    after["audit"] = evidence::audit(&after, true);
    let admin = row(&after, Check::Admin);
    let listener_pending =
        admin["status"] == "warn" && admin["details"]["listener_update_acknowledged"] == false;
    let verified = outcome.is_ok()
        && row(&after, Check::Process)["status"] == "pass"
        && (admin["status"] == "pass" || listener_pending);
    let mut record = evidence(&after);
    // Keep exception text out of captures. Preserve the graceful timeout
    // even when a later attempt succeeds or fails for a different reason.
    let failure = match &outcome {
        Err((reason, _)) => Some(*reason),
        Ok(()) if !verified => Some(Failure::VerificationFailed),
        Ok(()) => None,
    };
    record["recovery"] = json!({
        "requested":operation, "command_completed":outcome.is_ok(),
        "proxy_and_admin_verified":verified, "failure_reason":failure,
        "graceful_shutdown_timed_out":timed_out, "force_confirmed":force_confirmed,
    });
    safeyolo_proxy::guest_commands::write_json(&dir.join("after.json"),&record)
        .map_err(|error|format!("Recovery attempted. Cannot save the recheck ({error}). Inspect {command} doctor. Earlier evidence remains in {}.",display_path(&dir)))?;
    if force_confirmed == Some(false) {
        println!(
            "{}",
            cli_spec::template("doctor", "force_declined", &[("command", command)])
        );
        return Ok(1);
    }
    if let Err((_, error)) = outcome {
        return Err(format!("Recovery did not complete ({error}). Inspect {command} doctor and {command} logs --help.").into());
    }
    if !verified {
        return Err(format!(
            "Recovery ran but proxy and Admin health remain unverified. Inspect {command} doctor."
        )
        .into());
    }
    if listener_pending {
        println!(
            "Proxy and Admin responded. Listener activation is still unconfirmed. {}",
            text(&admin["next_action"])
        );
    }
    println!(
        "{}",
        cli_spec::template("doctor", "verified", &[("path", &display_path(&dir))])
    );
    Ok(after["exit_code"].as_i64().unwrap_or(1) as i32)
}
