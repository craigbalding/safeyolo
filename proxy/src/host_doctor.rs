//! Diagnose actual native request execution through each configured agent UDS.

use hyper::Method;
use rustls::pki_types::pem::PemObject;
use safeyolo_proxy::{
    Error, cli_spec, native_client, native_config,
    operator_output::{json_requested, path as display_path, text},
    policy::native::control_label,
    request_trace::triage::{self, Execution},
    trace::REQUEST_CONTROLS,
};
use serde_json::{Value, json};
use std::{io::Write, path::Path};
// Stable diagnostic keys are independent of operator-facing labels.
macro_rules! checks {
    ($($kind:ident => ($id:literal, $label:literal)),+ $(,)?) => {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Check { $($kind),+ }
        impl Check {
            fn id(self) -> &'static str { match self { $(Self::$kind => $id),+ } }
            fn from_id(id: &str) -> Option<Self> {
                match id { $($id => Some(Self::$kind)),+, _ => None }
            }
            fn label(self) -> &'static str { match self { $(Self::$kind => $label),+ } }
        }
    };
}
checks! {
    Config => ("config", "Configuration"),
    Policy => ("policy", "Saved policy"),
    ActivePolicy => ("active_policy", "Active policy"),
    Certificate => ("certificate", "TLS certificate"),
    Trust => ("trust", "Upstream CA trust"),
    Tokens => ("tokens", "Local API tokens"),
    Linux => ("linux", "Linux runtime and namespaces"),
    Guest => ("guest", "Guest inputs"),
    Storage => ("storage", "Local storage"),
    Resources => ("resources", "Host resources"),
    Sandbox => ("sandbox", "Sandbox connectivity"),
    Logs => ("logs", "Local logs"),
    Flows => ("flows", "Retained flow store"),
    Process => ("process", "Proxy process"),
    Admin => ("admin", "Admin API and runtime identity"),
    Pipeline => ("pipeline", "Request pipeline and egress controls"),
    Coord => ("coord", "Coord message plane"),
    Credentials => ("credentials", "Credential store"),
    Approvals => ("approvals", "Pending approvals"),
    Traffic => ("traffic", "Live traffic view"),
    Agents => ("agents", "Agent runtimes"),
    Helper => ("helper", "Virtualization helper"),
    HelperIdentity => ("helper_identity", "Virtualization helper identity"),
    Terminal => ("terminal", "Interactive terminal"),
    Serving => ("serving", "Proxy availability for running agents"),
}

#[path = "host_doctor/evidence.rs"]
mod evidence;
#[path = "host_doctor/local.rs"]
mod local;
#[path = "host_doctor/recovery.rs"]
mod recovery;
#[path = "host_doctor/symptom.rs"]
mod symptom;
pub use recovery::run;

fn has_active_sandbox(observed: &Value) -> bool {
    observed["agents"].as_array().is_some_and(|agents| {
        agents.iter().any(|agent| {
            matches!(
                agent["runtime_state"].as_str(),
                Some("running" | "starting" | "degraded")
            )
        })
    })
}

fn pending(name: &str) {
    if !json_requested() {
        println!(
            "{}",
            cli_spec::template("doctor", "pending", &[("check", name)])
        );
        let _ = std::io::stdout().flush();
    }
}

fn check(
    checks: &mut Vec<Value>,
    name: Check,
    status: &str,
    message: impl ToString,
    next: &str,
    details: Value,
) {
    let row = json!({"id":name.id(),"name":name.label(),"status":status,"message":message.to_string(),"next_action":next,"details":details});
    if !json_requested() {
        show_check(&row);
        let _ = std::io::stdout().flush();
    }
    checks.push(row);
}

// A recorded process can outlive its ability to answer JetStream. Keep its
// birth identity and saved endpoint separate from the proxy client's snapshot.
async fn coord_health(root: &Path, value: &mut Value) -> (&'static str, &'static str) {
    let record = safeyolo_proxy::coord_rooms::record(root);
    let process = match &record {
        Ok(Some(saved)) => {
            match safeyolo_proxy::host_lifecycle::service_process::same_process(saved) {
                Ok(true) => "matching",
                Ok(false) => "absent",
                Err(_) => "unknown",
            }
        }
        Ok(None) => "absent",
        Err(_) => "unknown",
    };
    let saved = record.ok().flatten();
    let matches = saved.as_ref().and_then(|saved| {
        let endpoint = saved["local_endpoint"].as_object()?;
        Some(endpoint == value["local_endpoint"].as_object()?)
    });
    let result = coord_verdict(value, process, matches);
    if value.is_object() {
        value["recorded_process"] = json!(process);
        value["endpoint_matches_saved"] = json!(matches);
        let disabled = if result.0 == "fail"
            && process == "matching"
            && matches == Some(true)
            && let Some(saved) = saved
        {
            safeyolo_proxy::coord_rooms::jetstream_disabled(root, &saved).await
        } else {
            None
        };
        value["jetstream_disabled"] = json!(disabled);
        if disabled == Some(true) {
            return (
                "fail",
                "The verified NATS broker reports that JetStream is disabled. Room delivery is unverified.",
            );
        }
    }
    result
}

fn coord_verdict(
    value: &Value,
    process: &str,
    matches: Option<bool>,
) -> (&'static str, &'static str) {
    let connection = value["local_connection"].as_str();
    let response = value["broker_response"].as_str();
    match (connection, response) {
        (Some("Connected"), Some("timeout")) => (
            "fail",
            "The NATS client reported connected but the JetStream query timed out.",
        ),
        (Some("Connected"), Some("unavailable")) => (
            "fail",
            "The connected NATS client could not read JetStream state.",
        ),
        _ if process == "matching" && matches == Some(false) => (
            "warn",
            "The proxy's NATS endpoint differs from the process record. Check a fresh room read.",
        ),
        (Some("Connected"), Some("responded")) => {
            ("pass", "JetStream responded. Room delivery was not tested.")
        }
        (None | Some("Disconnected" | "Pending"), Some("unverified")) if process == "absent" => (
            "warn",
            "No matching NATS process record or connected proxy client was observed. Room delivery is unverified.",
        ),
        (Some("Disconnected" | "Pending"), Some("unverified")) => (
            "warn",
            "The proxy's NATS client is disconnected or pending. JetStream was not tested.",
        ),
        (None, Some("unverified")) => (
            "warn",
            "No local NATS client was observed. JetStream and room delivery are unverified.",
        ),
        _ => (
            "unknown",
            "NATS connection and JetStream evidence is incomplete or inconsistent.",
        ),
    }
}

/// Diagnose prerequisites before their dependents. These are observations;
/// collecting a report never starts services or applies a recovery.
async fn report(path: &Path) -> (Value, Option<recovery::Action>) {
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
        time::Duration,
    };
    let root = path.parent().unwrap_or(Path::new("."));
    let build = json!({"definition_version":safeyolo_proxy::definition_version(),"version":env!("CARGO_PKG_VERSION"),"commit":safeyolo_proxy::build_revision(),"profile":safeyolo_proxy::build_profile()});
    if !json_requested() {
        println!(
            "safeyolo {} commit={} profile={}",
            text(&build["version"]),
            text(&build["commit"]),
            text(&build["profile"])
        );
        println!(
            "{}",
            cli_spec::template("doctor", "instance", &[("path", &display_path(root))])
        );
        pending("configuration");
    }
    let command = safeyolo_proxy::host_lifecycle::recovery_command().unwrap_or_else(|_| {
        format!(
            "the installed CLI with --config {}",
            safeyolo_proxy::host_lifecycle::shell_quote(&path.to_string_lossy())
        )
    });
    let mut checks = Vec::new();
    let config = match native_config::read(path) {
        Ok(config) => {
            check(
                &mut checks,
                Check::Config,
                "pass",
                safeyolo_proxy::cli_spec::template("doctor", "configuration_loaded", &[]),
                "",
                Value::Null,
            );
            Some(config)
        }
        Err(error) => {
            let missing = path.try_exists().is_ok_and(|exists| !exists);
            check(
                &mut checks,
                Check::Config,
                "fail",
                if missing {
                    safeyolo_proxy::cli_spec::template(
                        "doctor",
                        "configuration_missing",
                        &[("path", &safeyolo_proxy::operator_output::path(path))],
                    )
                } else {
                    format!("{}: {error}", safeyolo_proxy::operator_output::path(path))
                },
                &safeyolo_proxy::cli_spec::template(
                    "doctor",
                    if missing {
                        "install_missing"
                    } else {
                        "configuration_repair"
                    },
                    &[(
                        "path",
                        &safeyolo_proxy::operator_output::path(if missing { root } else { path }),
                    )],
                ),
                Value::Null,
            );
            None
        }
    };
    if let Some(config) = &config {
        let policy = config
            .policy_file
            .as_deref()
            .ok_or_else(|| -> Error { "policy path is absent".into() })
            .and_then(|path| {
                safeyolo_proxy::policy::Policy::from_native_path(path)
                    .map(|_| ())
                    .map_err(Error::from)
            });
        match policy {
            Ok(()) => check(
                &mut checks,
                Check::Policy,
                "pass",
                safeyolo_proxy::cli_spec::template("doctor", "policy_valid", &[]),
                "",
                Value::Null,
            ),
            Err(error) => check(
                &mut checks,
                Check::Policy,
                "fail",
                error,
                &format!(
                    "Run {command} policy check {} and repair the reported rule.",
                    config.policy_file.as_deref().map_or_else(
                        || "FILE".to_owned(),
                        |path| safeyolo_proxy::host_lifecycle::shell_quote(&path.to_string_lossy())
                    )
                ),
                Value::Null,
            ),
        }
        let ca = config
            .tls_ca_file
            .as_deref()
            .ok_or_else(|| "TLS CA path is absent".into())
            .and_then(safeyolo_proxy::tls::CertificateAuthority::load)
            .and_then(|ca| {
                ca.valid_at(time::OffsetDateTime::now_utc())
                    .then_some(())
                    .ok_or_else(|| "The selected proxy CA is not currently valid. Check the host clock and certificate dates.".into())
            });
        match ca {
            Ok(_) => check(
                &mut checks,
                Check::Certificate,
                "pass",
                safeyolo_proxy::cli_spec::template("doctor", "certificate_ready", &[]),
                "",
                Value::Null,
            ),
            Err(error) => check(
                &mut checks,
                Check::Certificate,
                "fail",
                error,
                &format!(
                    "Inspect {command} tls ca and restore the selected instance's CA; existing guests trust that identity."
                ),
                Value::Null,
            ),
        }
        if let Some(path) = &config.upstream_ca_file {
            let certificates = fs::read(path)
                .map_err(safeyolo_proxy::Error::from)
                .and_then(|bytes| {
                    let certs = rustls::pki_types::CertificateDer::pem_slice_iter(&bytes)
                        .collect::<Result<Vec<_>, _>>()?;
                    if certs.is_empty() {
                        return Err("no PEM certificates found".into());
                    }
                    let mut store = rustls::RootCertStore::empty();
                    for cert in certs {
                        store.add(cert)?;
                    }
                    Ok(())
                });
            match certificates {
                Ok(()) => check(
                    &mut checks,
                    Check::Trust,
                    "pass",
                    path.display(),
                    "",
                    Value::Null,
                ),
                Err(error) => check(
                    &mut checks,
                    Check::Trust,
                    "fail",
                    error,
                    &format!(
                        "Use {command} tls upstream to inspect or select a valid PEM CA bundle."
                    ),
                    Value::Null,
                ),
            }
        } else {
            check(
                &mut checks,
                Check::Trust,
                "pass",
                safeyolo_proxy::cli_spec::template("doctor", "packaged_roots", &[]),
                "",
                Value::Null,
            );
        }
        let token_result =
            ["admin_token", "agent_token"]
                .iter()
                .try_for_each(|name| -> Result<(), Error> {
                    let path = config.data_dir().join(name);
                    let meta = fs::symlink_metadata(&path)?;
                    if !meta.is_file()
                        || meta.uid() != unsafe { libc::geteuid() }
                        || meta.permissions().mode() & 0o077 != 0
                    {
                        return Err(format!(
                            "{} must be an ordinary private file owned by your UID",
                            path.display()
                        )
                        .into());
                    }
                    if fs::read(&path)?.is_empty() {
                        return Err(format!("{} is empty", path.display()).into());
                    }
                    Ok(())
                });
        match token_result {
            Ok(()) => check(
                &mut checks,
                Check::Tokens,
                "pass",
                safeyolo_proxy::cli_spec::template("doctor", "tokens_ready", &[]),
                "",
                Value::Null,
            ),
            Err(error) => check(
                &mut checks,
                Check::Tokens,
                "fail",
                error,
                "Inspect the named file's ownership and mode; restore its original token before retrying.",
                Value::Null,
            ),
        }
        #[cfg(target_os = "linux")]
        {
            pending(Check::Linux.label());
            let mut runtime = safeyolo_proxy::linux_host::runsc_report();
            if runtime["state"] != "ready" {
                runtime["next_action"] = json!(format!(
                    "Run {command} host prepare, then retry {command} doctor."
                ));
            }
            check(
                &mut checks,
                Check::Linux,
                if runtime["state"] == "ready" {
                    "pass"
                } else {
                    "fail"
                },
                match runtime["platform_selection"].as_str() {
                    Some(platform) => format!(
                        "{}; prerequisite selection: {platform}",
                        runtime["version"].as_str().unwrap_or_default()
                    ),
                    None => runtime["error"]
                        .as_str()
                        .or_else(|| runtime["version"].as_str())
                        .unwrap_or("Runtime prerequisites unavailable")
                        .into(),
                },
                runtime["next_action"].as_str().unwrap_or(""),
                runtime.clone(),
            );
        }
        #[cfg(target_os = "macos")]
        {
            pending("macOS runtime");
            checks.extend(macos_runtime_checks(root, &command).await);
        }
        pending("guest inputs");
        match safeyolo_proxy::guest_acquisition::inspect_boot_inputs(root) {
            Ok(_inputs) => check(
                &mut checks,
                Check::Guest,
                "pass",
                safeyolo_proxy::cli_spec::template("doctor", "guest_ready", &[]),
                "",
                Value::Null,
            ),
            Err(error) => check(
                &mut checks,
                Check::Guest,
                "fail",
                error,
                &format!(
                    "Use the matching installer with --instance-dir {} to restore compatible guest inputs.",
                    safeyolo_proxy::host_lifecycle::shell_quote(&root.to_string_lossy())
                ),
                Value::Null,
            ),
        }
        pending("local storage");
        let storage_config = config.clone();
        match tokio::task::spawn_blocking(move || storage_checks(&storage_config)).await {
            Ok(storage) => checks.extend(storage),
            Err(error) => check(
                &mut checks,
                Check::Storage,
                "unknown",
                error,
                "Retry doctor; local storage was not inspected.",
                Value::Null,
            ),
        }
    } else {
        for name in [
            Check::Policy,
            Check::Certificate,
            Check::Trust,
            Check::Tokens,
            Check::Guest,
            Check::Sandbox,
            Check::Logs,
            Check::Flows,
        ] {
            check(
                &mut checks,
                name,
                "skip",
                "Configuration prerequisite failed",
                "",
                Value::Null,
            );
        }
    }
    let owned = if config.is_some() {
        safeyolo_proxy::host_commands::owned_proxy()
    } else {
        Ok(None)
    };
    let live = matches!(owned, Ok(Some(_)));
    if let Some(config) = &config {
        local::resources(
            &mut checks,
            config,
            owned.as_ref().ok().and_then(Option::as_ref),
            &command,
        );
    }
    let mut failure = None;
    let inspect = format!("Inspect {command} status and the Admin check before starting a proxy.");
    check(
        &mut checks,
        Check::Process,
        if config.is_none() {
            "skip"
        } else if owned.is_err() {
            "unknown"
        } else if live {
            "pass"
        } else {
            "warn"
        },
        if owned.is_err() {
            "Cannot verify the recorded proxy process"
        } else if live {
            "Owned current process verified; this does not prove agent readiness"
        } else {
            "No verified running proxy. A stop and an unexpected exit can leave the same record."
        },
        if owned.is_err() {
            "Inspect data/proxy-process.json and the selected configuration before retrying."
        } else if live {
            ""
        } else {
            &inspect
        },
        owned
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .map_or(Value::Null, |v| json!({"pid":v["pid"]})),
    );
    // Probe the authenticated API even when the launch record is unavailable.
    // A record is ownership evidence, not a substitute for capability health.
    let admin = if let Some(config) = &config {
        pending(Check::Admin.label());
        let record = owned.as_ref().ok().and_then(Option::as_ref);
        match recovery::admin_identity(path, config, record).await {
            Ok(value) => {
                let acknowledged = value["listener_update_acknowledged"] != false;
                let next = if acknowledged {
                    String::new()
                } else {
                    format!(
                        "Run {command} doctor --json after reload to check each listener. If the mismatch persists, inspect {} before retrying.",
                        safeyolo_proxy::host_lifecycle::shell_quote(
                            &root.join("logs/proxy.log").to_string_lossy()
                        )
                    )
                };
                check(
                    &mut checks,
                    Check::Admin,
                    if acknowledged { "pass" } else { "warn" },
                    if acknowledged {
                        "Authenticated current runtime responded"
                    } else {
                        "Admin responded, but readiness does not confirm the saved listener update"
                    },
                    &next,
                    value,
                );
                true
            }
            Err((kind, error)) => {
                failure = kind;
                check(
                    &mut checks,
                    Check::Admin,
                    if live { "fail" } else { "warn" },
                    error,
                    &format!(
                        "Check the selected Admin port, token file and {}. Inspect {} if startup failed.",
                        safeyolo_proxy::host_lifecycle::shell_quote(
                            &config.readiness_file.to_string_lossy()
                        ),
                        safeyolo_proxy::host_lifecycle::shell_quote(
                            &root.join("logs/proxy.log").to_string_lossy()
                        )
                    ),
                    json!({"failure":failure}),
                );
                false
            }
        }
    } else {
        check(
            &mut checks,
            Check::Admin,
            "skip",
            "Requires a verified running proxy",
            "",
            Value::Null,
        );
        false
    };
    if admin {
        pending("request pipeline and egress controls");
        let result = pipeline(path).await;
        let verdict = result["verdict"].as_str().unwrap_or("unknown").to_owned();
        let no_listeners = result["agents"].as_array().is_some_and(Vec::is_empty);
        check(
            &mut checks,
            Check::Pipeline,
            &verdict,
            if no_listeners {
                "No agent proxy listeners are configured; no requests were probed"
            } else {
                "Host requests exercise each configured Unix listener and its control trace"
            },
            &if no_listeners {
                format!(
                    "Run {command} agent launch from your workspace, then rerun {command} doctor."
                )
            } else {
                format!(
                    "Inspect failed pipeline findings with {command} doctor --json; repair the named control or listener."
                )
            },
            result,
        );
        for (name, endpoint) in [
            (Check::ActivePolicy, "/admin/policy/baseline"),
            (Check::Coord, "/admin/coord/diagnostics"),
            (Check::Credentials, "/admin/credentials/status"),
            (Check::Approvals, "/admin/approvals"),
            (Check::Traffic, "/admin/traffic/flows?filter="),
        ] {
            pending(name.label());
            match native_client::admin(
                path,
                endpoint,
                Method::GET,
                Value::Null,
                Duration::from_secs(5),
            )
            .await
            {
                Ok(value) => {
                    if name == Check::ActivePolicy {
                        local::active_policy(&mut checks, &value, &command);
                        continue;
                    }
                    if name == Check::Traffic {
                        let Some(flows) = value["flows"].as_array() else {
                            check(
                                &mut checks,
                                name,
                                "unknown",
                                "The live traffic response has no flow list",
                                &format!("Retry {command} traffic list."),
                                Value::Null,
                            );
                            continue;
                        };
                        let waiting: Vec<_> = flows
                            .iter()
                            .filter_map(safeyolo_audit_log::diagnostic::pending)
                            .collect();
                        let count = flows.iter().filter(|row| row["state"] == "pending").count();
                        let mut message = format!("{count} pending in the live traffic view");
                        if let Some(first) = waiting.first() {
                            message.push_str(&format!(
                                ". {} ({}) {} {} Inspect with {command} traffic show {} --agent {} --json",
                                text(&first["agent"]),
                                text(&first["request_id"]),
                                text(&first["conclusion"]),
                                text(&first["next"]),
                                text(&first["request_id"]),
                                text(&first["agent"])
                            ));
                        }
                        if count > waiting.len() {
                            message
                                .push_str(". Some pending requests lack agent or request scope.");
                        }
                        check(
                            &mut checks,
                            name,
                            "pass",
                            message,
                            "",
                            json!({"count":count,"pending":waiting}),
                        );
                        continue;
                    }
                    if name == Check::Approvals {
                        match value["approvals"].as_array() {
                            Some(approvals) => check(
                                &mut checks,
                                name,
                                if approvals.is_empty() { "pass" } else { "warn" },
                                format!("{} pending operator decisions", approvals.len()),
                                if approvals.is_empty() { String::new() } else {
                                    format!("Run {command} watch to review the agent, destination and requested authority before deciding.")
                                }.as_str(),
                                json!({"count":approvals.len()}),
                            ),
                            None => check(
                                &mut checks,
                                name,
                                "unknown",
                                "The current approvals response has no decision list",
                                &format!("Retry {command} approvals list; an unavailable list is not an empty queue."),
                                Value::Null,
                            ),
                        }
                        continue;
                    }
                    if name == Check::Coord {
                        let mut value = value;
                        let (status, message) = coord_health(root, &mut value).await;
                        let invalid = checks
                            .iter()
                            .any(|r| r["id"] == Check::Policy.id() && r["status"] != "pass");
                        let guidance = if invalid {
                            format!(
                                "Repair the saved policy before checking room access. Agent identity lookup reads the saved file. Inspect {command} policy show."
                            )
                        } else if value["jetstream_disabled"] == true {
                            format!(
                                "Inspect {command} coord status and restore JetStream on this broker. Check {command} coord history ROOM before repeating an unconfirmed send."
                            )
                        } else {
                            format!(
                                "Inspect {command} coord status. If the managed broker is stopped, run {command} coord start. Check {command} coord history ROOM before repeating an unconfirmed send."
                            )
                        };
                        check(
                            &mut checks,
                            name,
                            if invalid && status == "pass" {
                                "warn"
                            } else {
                                status
                            },
                            message,
                            &guidance,
                            value,
                        );
                        continue;
                    }
                    let availability = value["availability"]
                        .as_str()
                        .unwrap_or("available")
                        .to_owned();
                    let status = if matches!(availability.as_str(), "locked" | "absent") {
                        "warn"
                    } else if availability == "unavailable" {
                        "unknown"
                    } else {
                        "pass"
                    };
                    check(
                        &mut checks,
                        name,
                        status,
                        availability,
                        if name == Check::Credentials && status == "warn" {
                            "Only operations needing stored credentials require selection or unlock; other traffic remains available."
                        } else {
                            ""
                        },
                        value,
                    );
                }
                Err(error) => check(
                    &mut checks,
                    name,
                    "unknown",
                    error,
                    &format!(
                        "Inspect {command} diagnose and {command} logs; unavailable data is not an empty result."
                    ),
                    Value::Null,
                ),
            }
        }
    } else {
        if let Some(config) = config.as_ref().filter(|_| live) {
            pending("independent local request path");
            let result = recovery::listener_health(config).await;
            let (status, message) = match result["responsive"].as_bool() {
                Some(true)
                    if result["agents"].as_array().is_some_and(|agents| {
                        agents.iter().any(|a| a["probe_outcome"] != "responded")
                    }) =>
                {
                    (
                        "warn",
                        "Only some listeners returned HTTP. Inspect each agent separately. Remote inference remains unverified.",
                    )
                }
                Some(true) => (
                    "pass",
                    "Configured listeners returned HTTP independently of the Admin check. Control traces and remote inference remain unverified.",
                ),
                Some(false) => (
                    "fail",
                    "No configured listener replied to the local request probe.",
                ),
                None => (
                    "skip",
                    "No configured listener could independently confirm request handling.",
                ),
            };
            check(
                &mut checks,
                Check::Pipeline,
                status,
                message,
                &format!("Inspect {command} doctor --json for individual listener observations."),
                result,
            );
        } else {
            check(
                &mut checks,
                Check::Pipeline,
                "skip",
                "Requires an owned proxy or authenticated Admin API",
                "",
                Value::Null,
            );
        }
        for name in [
            Check::ActivePolicy,
            Check::Coord,
            Check::Credentials,
            Check::Approvals,
            Check::Traffic,
        ] {
            check(
                &mut checks,
                name,
                "skip",
                "Requires the authenticated Admin API",
                "",
                Value::Null,
            );
        }
    }
    if config.is_some() {
        pending("agent runtimes");
        match safeyolo_host_lifecycle::host_lifecycle::operate("list", None).await {
            Ok(value) => {
                local::sandboxes(&mut checks, root, &value, &command);
                let uncertain = value["agents"].as_array().is_none_or(|agents| {
                    agents.iter().any(|agent| {
                        agent["runtime_state"] == "unknown" || !agent["runtime_error"].is_null()
                    })
                });
                let commands = value["agents"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|agent| {
                        agent["runtime_state"] == "unknown" || !agent["runtime_error"].is_null()
                    })
                    .filter_map(|agent| agent["name"].as_str())
                    .map(|name| {
                        format!(
                            "{command} agent diagnostics {}",
                            safeyolo_proxy::host_lifecycle::shell_quote(name)
                        )
                    })
                    .collect::<Vec<_>>();
                let next = if commands.is_empty() {
                    format!("Inspect {command} agent list for the affected agent.")
                } else {
                    format!("Run {}.", commands.join("; "))
                };
                check(
                    &mut checks,
                    Check::Agents,
                    if uncertain { "unknown" } else { "pass" },
                    "Current backend observations; stopped agents do not need to be started",
                    if uncertain { &next } else { "" },
                    value,
                );
            }
            Err(error) => check(
                &mut checks,
                Check::Agents,
                "unknown",
                error,
                &format!("Inspect {command} agent list and {command} policy show."),
                Value::Null,
            ),
        }
    } else {
        check(
            &mut checks,
            Check::Agents,
            "skip",
            "Configuration prerequisite failed",
            "",
            Value::Null,
        );
    }
    if !live
        && !admin
        && checks
            .iter()
            .any(|c| c["id"] == Check::Agents.id() && has_active_sandbox(&c["details"]))
    {
        check(
            &mut checks,
            Check::Serving,
            "fail",
            "Agent sandboxes are active but no serving proxy could be verified.",
            &format!(
                "Inspect {command} status and the proxy checks above. Leave the sandboxes running."
            ),
            Value::Null,
        );
    }
    let counts: serde_json::Map<String, Value> = ["pass", "warn", "fail", "skip", "unknown"]
        .iter()
        .map(|status| {
            (
                (*status).to_owned(),
                json!(
                    checks
                        .iter()
                        .filter(|check| check["status"] == *status)
                        .count()
                ),
            )
        })
        .collect();
    let failed = counts["fail"].as_u64().unwrap_or(0) + counts["unknown"].as_u64().unwrap_or(0) > 0;
    let mut report = json!({"observed_at": time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).ok(), "root":root,"config":path,"build":build,"checks":checks,"counts":counts,"exit_code":i32::from(failed),
        "verdict":if failed { "fail" } else if counts["warn"].as_u64().unwrap_or(0) > 0 { "warn" } else { "pass" }});
    let action = recovery::diagnose(&mut report, owned, failure, &command);
    if !json_requested() {
        show_summary(&report);
    }
    (report, action)
}

#[cfg(target_os = "macos")]
async fn macos_runtime_checks(root: &Path, command: &str) -> Vec<Value> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt, time::Duration};
    use tokio::{process::Command, time::timeout};

    let mut checks = Vec::new();
    let helper = root.join("bin/safeyolo-vm");
    let recovery = format!(
        "Inspect the helper at {}; reinstall a matching host package if needed, then rerun {command} doctor.",
        helper.display()
    );
    if helper.is_file() {
        // Both commands observe the installed helper without starting a VM.
        let mut capability_command = Command::new(&helper);
        capability_command.arg("check").kill_on_drop(true);
        let mut identity_command = Command::new(&helper);
        identity_command
            .args(["--version", "--json"])
            .kill_on_drop(true);
        let (capability, identity) = tokio::join!(
            timeout(Duration::from_secs(3), capability_command.output()),
            timeout(Duration::from_secs(3), identity_command.output())
        );
        let (status, message) = match capability {
            Ok(Ok(output)) if !output.status.success() => (
                "fail",
                format!(
                    "{} check failed ({}): {}",
                    helper.display(),
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ),
            Ok(Ok(output))
                if output.stdout.trim_ascii() == b"safeyolo-vm check: ok"
                    && output.stderr.trim_ascii().is_empty() =>
            {
                (
                    "pass",
                    "Apple Virtualization.framework capability check passed".to_owned(),
                )
            }
            Ok(Ok(_)) => (
                "unknown",
                "Helper returned an unexpected capability response".to_owned(),
            ),
            Ok(Err(error)) => (
                "fail",
                format!("Cannot execute {} check: {error}", helper.display()),
            ),
            Err(_) => (
                "unknown",
                "Helper capability check timed out after 3 seconds".to_owned(),
            ),
        };
        check(
            &mut checks,
            Check::Helper,
            status,
            message,
            if status == "pass" { "" } else { &recovery },
            json!({"path":helper}),
        );

        let identity = match identity {
            Ok(Ok(output)) if output.status.success() => {
                serde_json::from_slice::<Value>(&output.stdout)
                    .map_err(|error| format!("Helper build identity is unreadable: {error}"))
            }
            Ok(Ok(output)) => Err(format!("Helper build identity failed ({})", output.status)),
            Ok(Err(error)) => Err(format!("Cannot read helper build identity: {error}")),
            Err(_) => Err("Helper build identity timed out after 3 seconds".to_owned()),
        };
        match identity {
            Ok(identity)
                if identity["schema_version"] == 1
                    && [
                        "helper_version",
                        "version",
                        "git_sha",
                        "build_profile",
                        "architecture",
                    ]
                    .iter()
                    .all(|key| identity[*key].as_str().is_some_and(|text| !text.is_empty())) =>
            {
                let mut warnings = Vec::new();
                if identity["get_task_allow"] == true {
                    warnings.push("local debugger access is enabled; authorized debuggers may inspect or modify helper memory and execution");
                }
                if identity["get_task_allow"].as_bool().is_none()
                    || identity["hardened_runtime"].as_bool().is_none()
                {
                    warnings.push("running signing posture is unavailable");
                } else if identity["hardened_runtime"] == false {
                    warnings.push("hardened runtime is disabled");
                }
                if !matches!(
                    identity["build_profile"].as_str(),
                    Some("production" | "development")
                ) || identity["git_sha"] == "unknown"
                {
                    warnings.push("source/build identity is incomplete");
                }
                let message = format!(
                    "helper={}, SafeYolo={}, source={}, tree={}, profile={}, architecture={}{}",
                    identity["helper_version"].as_str().unwrap(),
                    identity["version"].as_str().unwrap(),
                    identity["git_sha"].as_str().unwrap(),
                    match identity["git_dirty"].as_bool() {
                        Some(true) => "modified",
                        Some(false) => "clean",
                        None => "unknown",
                    },
                    identity["build_profile"].as_str().unwrap(),
                    identity["architecture"].as_str().unwrap(),
                    if warnings.is_empty() {
                        String::new()
                    } else {
                        format!("; {}", warnings.join("; "))
                    }
                );
                check(
                    &mut checks,
                    Check::HelperIdentity,
                    if warnings.is_empty() { "pass" } else { "warn" },
                    message,
                    if warnings.is_empty() { "" } else { &recovery },
                    identity,
                );
            }
            Ok(_) => check(
                &mut checks,
                Check::HelperIdentity,
                "unknown",
                "Helper returned an incomplete build identity",
                &recovery,
                Value::Null,
            ),
            Err(error) => check(
                &mut checks,
                Check::HelperIdentity,
                "unknown",
                error,
                &recovery,
                Value::Null,
            ),
        }
    } else {
        check(
            &mut checks,
            Check::Helper,
            "fail",
            format!("Packaged helper absent at {}", helper.display()),
            &recovery,
            Value::Null,
        );
        check(
            &mut checks,
            Check::HelperIdentity,
            "skip",
            "Requires the installed virtualization helper",
            "",
            Value::Null,
        );
    }
    let terminal = root.join("bin/vsock-term");
    let executable = terminal.is_file()
        && CString::new(terminal.as_os_str().as_bytes())
            .is_ok_and(|path| unsafe { libc::access(path.as_ptr(), libc::X_OK) } == 0);
    let terminal_recovery = format!(
        "Restore the terminal executable at {} from a matching host package, then rerun {command} doctor.",
        terminal.display()
    );
    check(
        &mut checks,
        Check::Terminal,
        if executable { "pass" } else { "fail" },
        if executable {
            format!(
                "Installed terminal executable at {}; guest/control health is reported by Agent runtimes",
                terminal.display()
            )
        } else {
            format!(
                "Terminal executable is missing or inaccessible at {}",
                terminal.display()
            )
        },
        if executable { "" } else { &terminal_recovery },
        json!({"path":terminal}),
    );
    checks
}

fn storage_checks(config: &safeyolo_proxy::Config) -> Vec<Value> {
    use std::{fs, os::fd::AsRawFd};
    let mut checks = Vec::new();
    let logs = (|| -> Result<Value, Error> {
        let Some(path) = &config.audit_log_path else {
            return Ok(json!({"enabled":false}));
        };
        let bytes = match fs::metadata(path) {
            Ok(meta) if meta.is_file() => Some(meta.len()),
            Ok(_) => return Err(format!("{} is not an ordinary audit file", path.display()).into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let mut parent = path.parent().unwrap_or(Path::new("."));
        while !parent.exists() {
            parent = parent
                .parent()
                .ok_or("No existing audit parent directory")?;
        }
        let directory = fs::File::open(parent)?;
        let mut space = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // fstatvfs initializes the complete structure on success. The open
        // directory keeps this observation bound to the selected filesystem.
        if unsafe { libc::fstatvfs(directory.as_raw_fd(), space.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let space = unsafe { space.assume_init() };
        // Available blocks are u32 on macOS and u64 on Linux.
        #[allow(clippy::useless_conversion)]
        let free_bytes = u64::from(space.f_bavail).saturating_mul(space.f_frsize);
        Ok(json!({"enabled":true,"path":path,"bytes":bytes,"free_bytes":free_bytes}))
    })();
    match logs {
        Ok(value) if value["enabled"] == false => check(
            &mut checks,
            Check::Logs,
            "pass",
            "Audit file output is disabled",
            "",
            value,
        ),
        Ok(value) => {
            let low = value["free_bytes"].as_u64().unwrap_or(0) < 1_000_000_000;
            let large = value["bytes"].as_u64().unwrap_or(0) > 100_000_000;
            check(
                &mut checks,
                Check::Logs,
                if low {
                    "fail"
                } else if large {
                    "warn"
                } else {
                    "pass"
                },
                format!(
                    "{}: {}; {} bytes free",
                    value["path"].as_str().unwrap_or_default(),
                    value["bytes"].as_u64().map_or_else(
                        || "not created yet".to_owned(),
                        |bytes| format!("{bytes} bytes")
                    ),
                    value["free_bytes"]
                ),
                if low {
                    "Free space on the audit filesystem; preserve logs needed for current work."
                } else if large {
                    "Inspect the configured audit rotation and retain needed events before removing old logs."
                } else {
                    ""
                },
                value,
            );
        }
        Err(error) => check(
            &mut checks,
            Check::Logs,
            "unknown",
            error,
            "Inspect the configured audit path and its parent permissions; unavailable logs are not an empty history.",
            Value::Null,
        ),
    }
    let path = &config.flow_store_db_path;
    let flows = (|| -> Result<Option<Value>, Error> {
        let meta = match fs::metadata(path) {
            Ok(meta) if meta.is_file() => meta,
            Ok(_) => return Err("Not an ordinary flow database file".into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let connection = rusqlite::Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        connection.busy_timeout(std::time::Duration::from_millis(500))?;
        let count: i64 =
            connection.query_row("SELECT COUNT(*) FROM flows", [], |row| row.get(0))?;
        Ok(Some(
            json!({"path":path,"bytes":meta.len(),"count":count,"enabled":config.flow_store_enabled}),
        ))
    })();
    match flows {
        Ok(Some(value)) => {
            let large = value["bytes"].as_u64().unwrap_or(0) > 500_000_000;
            check(
                &mut checks,
                Check::Flows,
                if large { "warn" } else { "pass" },
                format!(
                    "{} flows, {} bytes at {}; capture {}",
                    value["count"],
                    value["bytes"],
                    path.display(),
                    if config.flow_store_enabled {
                        "enabled"
                    } else {
                        "disabled"
                    }
                ),
                if large {
                    "Inspect retained flows and configured retention before pruning needed evidence."
                } else {
                    ""
                },
                value,
            );
        }
        Ok(None) => check(
            &mut checks,
            Check::Flows,
            "pass",
            if config.flow_store_enabled {
                "No retained database yet; it is created when capture starts"
            } else {
                "Capture disabled; no retained database"
            },
            "",
            json!({"path":path,"enabled":config.flow_store_enabled,"exists":false}),
        ),
        Err(error) => check(
            &mut checks,
            Check::Flows,
            "unknown",
            format!("{}: {error}", path.display()),
            "Inspect the configured flow database and its permissions; doctor did not create or repair it.",
            Value::Null,
        ),
    }
    checks
}

fn show_check(check: &Value) {
    let status = text(&check["status"]).to_uppercase();
    println!(
        "{}",
        cli_spec::template(
            "doctor",
            "row",
            &[
                ("status", &format!("{status:<5}")),
                ("check", &format!("{:<30}", text(&check["name"]))),
                ("message", &text(&check["message"]))
            ]
        )
    );
    if check["status"] != "pass" && check["status"] != "skip" && check["next_action"] != "" {
        println!(
            "{}",
            cli_spec::template(
                "doctor",
                "guidance",
                &[
                    ("indent", &" ".repeat(status.len() + 2)),
                    ("next", &text(&check["next_action"]))
                ]
            )
        );
    }
}

fn show_summary(report: &Value) {
    let counts = &report["counts"];
    println!(
        "{}",
        cli_spec::template(
            "doctor",
            "summary",
            &[
                ("passed", &text(&counts["pass"])),
                ("warnings", &text(&counts["warn"])),
                ("failed", &text(&counts["fail"])),
                ("skipped", &text(&counts["skip"])),
                ("unknown", &text(&counts["unknown"])),
                ("verdict", &text(&report["verdict"]))
            ]
        )
    );
}

fn probe_outcome(error: &Error) -> &'static str {
    use std::io::ErrorKind;
    match error.downcast_ref::<std::io::Error>().map(|e| e.kind()) {
        Some(ErrorKind::NotFound) => "socket_missing",
        Some(ErrorKind::ConnectionRefused) => "socket_refused",
        Some(ErrorKind::PermissionDenied) => "socket_denied",
        _ if error.is::<tokio::time::error::Elapsed>() => "timeout",
        _ => "unverified",
    }
}

pub async fn pipeline(config_path: &Path) -> Value {
    let config = match native_config::read(config_path) {
        Ok(config) => config,
        Err(error) => {
            return json!({"verdict":"fail", "findings":[format!("Cannot read proxy settings: {error}")], "agents":[]});
        }
    };
    let mut agents = Vec::new();
    for listener in &config.listeners {
        pending(&format!("listener for {}", text(&json!(listener.agent_id))));
        let mut result = match probe(listener, &config.data_dir().join("agent_token")).await {
            Ok(mut result) => {
                result["probe_outcome"] = json!("responded");
                result
            }
            Err(error) => {
                let outcome = probe_outcome(&error);
                json!({"verdict":"fail", "probe_outcome":outcome,
                    "findings":[format!("Pipeline probe unavailable: {error}")]})
            }
        };
        result["agent"] = json!(listener.agent_id);
        result["socket"] = json!(listener.socket_path);
        result["probe_origin"] = json!("host to configured agent Unix socket");
        agents.push(result);
    }
    let verdict = if agents.iter().any(|agent| agent["verdict"] == "fail") {
        "fail"
    } else if agents.is_empty() || agents.iter().any(|agent| agent["verdict"] == "warn") {
        "warn"
    } else {
        "pass"
    };
    json!({"verdict":verdict, "agents":agents,
        "findings":if config.listeners.is_empty() {vec!["No agent proxy listeners are configured; start an agent and rerun doctor"]} else {vec![]}})
}

async fn probe(listener: &safeyolo_proxy::AgentListener, token: &Path) -> Result<Value, Error> {
    let reply = native_client::pipeline_probe(&listener.socket_path).await?;
    let Some(request_id) = &reply.request_id else {
        return Ok(json!({"verdict":"fail", "probe_status":reply.status,
            "findings":["Pipeline probe returned no valid request ID; trace unavailable"]}));
    };
    let trace = native_client::helper(
        Some(&listener.socket_path),
        token,
        &format!("/trace?request_id={request_id}"),
        Method::GET,
        Value::Null,
    )
    .await;
    let mut result = match trace {
        Ok(trace) => classify(&trace, &listener.agent_id, request_id),
        Err(error) => {
            json!({"verdict":"fail", "findings":[format!("Pipeline trace unavailable: {error}")]})
        }
    };
    result["request_id"] = json!(request_id);
    result["probe_status"] = json!(reply.status);
    if reply.status != 200 || !reply.body_complete {
        result["verdict"] = json!("fail");
        result["findings"]
            .as_array_mut()
            .expect("doctor findings")
            .push(json!(format!(
                "Pipeline probe did not complete at its local sink (HTTP {}, body_complete={})",
                reply.status, reply.body_complete
            )));
    }
    Ok(result)
}

fn classify(trace: &Value, agent: &str, request_id: &str) -> Value {
    let mut findings = Vec::new();
    let mut failed = false;
    let mut warned = false;
    let owned = trace["agent_id"] == agent && trace["request_id"] == request_id;
    if !owned {
        failed = true;
        findings.push("Trace identity does not match the probed agent and request".to_owned());
    }
    if trace["truncated"] != false || trace["incomplete"] != false {
        failed = true;
        findings.push("Pipeline trace is incomplete or truncated".to_owned());
    }
    let empty = Vec::new();
    let steps = trace["steps"].as_array().unwrap_or(&empty);
    let absent = trace["not_loaded"].as_array().unwrap_or(&empty);
    let expected: Vec<_> = REQUEST_CONTROLS
        .iter()
        .map(|name| control_label(name))
        .collect();
    let mut observed = Vec::new();
    for step in steps {
        let Some(control) = step["control"].as_str() else {
            failed = true;
            findings.push("Trace step has no control name".to_owned());
            continue;
        };
        let execution = triage::execution(step);
        if execution == Execution::Error {
            failed = true;
            findings.push(format!(
                "{control}: execution failed ({})",
                step["reason"].as_str().unwrap_or("unknown")
            ));
        }
        if step["hook"] != "request" || !expected.contains(&control) || observed.contains(&control)
        {
            continue;
        }
        observed.push(control);
        match execution {
            Execution::Evaluated(_)
            | Execution::ControlDisabled
            | Execution::PolicyDisabled
            | Execution::Error => {}
            Execution::PriorResponse => {
                warned = true;
                let responder = step["details"]["preempted_by"]
                    .as_str()
                    .unwrap_or("an earlier control");
                findings.push(format!(
                    "{control}: not reached because an earlier response exists ({responder})"
                ));
            }
            Execution::UnknownBypass => {
                failed = true;
                findings.push(format!("{control}: unrecognised bypass reason"));
            }
            Execution::NotLoaded => {
                failed = true;
                findings.push(format!("{control}: not loaded"));
            }
            Execution::Unknown => {
                failed = true;
                findings.push(format!("{control}: execution state is unavailable"));
            }
        }
    }
    for control in &expected {
        if absent
            .iter()
            .any(|step| step["control"] == *control && step["state"] == "not_loaded")
        {
            failed = true;
            if !observed.contains(control) {
                findings.push(format!("{control}: not loaded"));
            }
        } else if !observed.contains(control) {
            failed = true;
            findings.push(format!(
                "{control}: no request execution evidence; trace incomplete"
            ));
        }
    }
    let reached_in_order: Vec<_> = expected
        .iter()
        .copied()
        .filter(|control| observed.contains(control))
        .collect();
    if !warned && observed != reached_in_order {
        failed = true;
        findings.push("Request control order does not match the native pipeline".to_owned());
    }
    if !steps.iter().any(|step| {
        step["control"] == "probe-sink"
            && step["hook"] == "request"
            && step["state"] == "evaluated"
            && step["outcome"] == "probe_terminated"
    }) {
        failed = true;
        findings.push("Local probe sink was not reached".to_owned());
    }
    json!({"verdict":if failed {"fail"} else if warned {"warn"} else {"pass"},
        "findings":findings, "steps":steps, "not_loaded":absent,
        "triage":if owned { &trace["triage"] } else { &Value::Null }})
}

#[cfg(test)]
#[path = "host_doctor/tests.rs"]
mod tests;
