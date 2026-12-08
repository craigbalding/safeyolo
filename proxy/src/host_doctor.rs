//! Diagnose actual native request execution through each configured agent UDS.

use rustls::pki_types::pem::PemObject;
use std::path::Path;

use hyper::Method;
use serde_json::{Value, json};

use crate::{
    Error, native_client, native_config, policy::native::control_label, trace::REQUEST_CONTROLS,
};

fn check(
    checks: &mut Vec<Value>,
    name: &str,
    status: &str,
    message: impl ToString,
    next: &str,
    details: Value,
) {
    checks.push(json!({"name":name,"status":status,"message":message.to_string(),"next_action":next,"details":details}));
}

/// Diagnose prerequisites before their dependents. These are observations;
/// doctor never starts a service, unlocks a store or rewrites host state.
pub(crate) async fn report(path: &Path) -> Value {
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::{fs, time::Duration};
    let root = path.parent().unwrap_or(Path::new("."));
    let command = crate::host_lifecycle::current_instance_command().unwrap_or_else(|_| {
        format!(
            "the installed CLI with --config {}",
            crate::host_lifecycle::shell_quote(&path.to_string_lossy())
        )
    });
    let mut checks = Vec::new();
    let config = match native_config::read(path) {
        Ok(config) => {
            check(
                &mut checks,
                "Configuration",
                "pass",
                crate::cli_spec::template("doctor", "configuration_loaded", &[]),
                "",
                Value::Null,
            );
            Some(config)
        }
        Err(error) => {
            check(
                &mut checks,
                "Configuration",
                "fail",
                if !path.exists() {
                    crate::cli_spec::template(
                        "doctor",
                        "configuration_missing",
                        &[("path", &crate::operator_output::path(path))],
                    )
                } else {
                    format!("{}: {error}", crate::operator_output::path(path))
                },
                &crate::cli_spec::template(
                    "doctor",
                    if !path.exists() {
                        "install_missing"
                    } else {
                        "configuration_repair"
                    },
                    &[(
                        "path",
                        &crate::operator_output::path(if !path.exists() { root } else { path }),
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
                crate::policy::Policy::from_native_path(path)
                    .map(|_| ())
                    .map_err(Error::from)
            });
        match policy {
            Ok(()) => check(
                &mut checks,
                "Saved policy",
                "pass",
                crate::cli_spec::template("doctor", "policy_valid", &[]),
                "",
                Value::Null,
            ),
            Err(error) => check(
                &mut checks,
                "Saved policy",
                "fail",
                error,
                &format!(
                    "Run {command} policy check {} and repair the reported rule.",
                    config.policy_file.as_deref().map_or_else(
                        || "FILE".to_owned(),
                        |path| crate::host_lifecycle::shell_quote(&path.to_string_lossy())
                    )
                ),
                Value::Null,
            ),
        }
        let ca = config
            .tls_ca_file
            .as_deref()
            .ok_or_else(|| "TLS CA path is absent".into())
            .and_then(crate::tls::CertificateAuthority::load);
        match ca {
            Ok(_) => check(
                &mut checks,
                "TLS certificate",
                "pass",
                crate::cli_spec::template("doctor", "certificate_ready", &[]),
                "",
                Value::Null,
            ),
            Err(error) => check(
                &mut checks,
                "TLS certificate",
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
                .map_err(crate::Error::from)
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
                    "Upstream CA trust",
                    "pass",
                    path.display(),
                    "",
                    Value::Null,
                ),
                Err(error) => check(
                    &mut checks,
                    "Upstream CA trust",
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
                "Upstream CA trust",
                "pass",
                crate::cli_spec::template("doctor", "packaged_roots", &[]),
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
                    #[cfg(windows)]
                    crate::host_files::read_private(&path)?;
                    #[cfg(unix)]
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
                "Local API tokens",
                "pass",
                crate::cli_spec::template("doctor", "tokens_ready", &[]),
                "",
                Value::Null,
            ),
            Err(error) => check(
                &mut checks,
                "Local API tokens",
                "fail",
                error,
                "Inspect the named file's ownership and mode; restore its original token before retrying.",
                Value::Null,
            ),
        }
        #[cfg(target_os = "linux")]
        {
            let mut runtime = crate::linux_host::runsc_report();
            if runtime["state"] != "ready" {
                runtime["next_action"] = json!(format!(
                    "Run {command} host prepare, then retry {command} doctor."
                ));
            }
            check(
                &mut checks,
                "Linux runtime and namespaces",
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
        checks.extend(macos_runtime_checks(root, &command).await);
        match crate::guest_acquisition::inspect_boot_inputs(root) {
            Ok(_inputs) => check(
                &mut checks,
                "Guest inputs",
                "pass",
                crate::cli_spec::template("doctor", "guest_ready", &[]),
                "",
                Value::Null,
            ),
            Err(error) => check(
                &mut checks,
                "Guest inputs",
                "fail",
                error,
                &format!(
                    "Use the matching installer with --instance-dir {} to restore compatible guest inputs.",
                    crate::host_lifecycle::shell_quote(&root.to_string_lossy())
                ),
                Value::Null,
            ),
        }
        let storage_config = config.clone();
        match tokio::task::spawn_blocking(move || storage_checks(&storage_config)).await {
            Ok(storage) => checks.extend(storage),
            Err(error) => check(
                &mut checks,
                "Local storage",
                "unknown",
                error,
                "Retry doctor; local storage was not inspected.",
                Value::Null,
            ),
        }
    } else {
        for name in [
            "Saved policy",
            "TLS certificate",
            "Upstream CA trust",
            "Local API tokens",
            "Guest inputs",
            "Sandbox runtime",
            "Local logs",
            "Retained flow store",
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
    let live = config.is_some() && crate::host_commands::proxy_live();
    let start = format!("Inspect the checks above, then run {command} start when ready.");
    check(
        &mut checks,
        "Proxy process",
        if config.is_none() {
            "skip"
        } else if live {
            "pass"
        } else {
            "warn"
        },
        if live {
            "Owned current process verified; this does not prove agent readiness"
        } else {
            "No verified running proxy"
        },
        if live { "" } else { &start },
        Value::Null,
    );
    // Probe the authenticated API even when the launch record is unavailable.
    // A record is ownership evidence, not a substitute for capability health.
    let admin = if config.is_some() {
        match native_client::admin(
            path,
            "/admin/runtime-identity",
            Method::GET,
            Value::Null,
            Duration::from_secs(5),
        )
        .await
        {
            Ok(value) if value["state"] == "active" => {
                check(
                    &mut checks,
                    "Admin API and runtime identity",
                    "pass",
                    "Authenticated current runtime responded",
                    "",
                    value,
                );
                true
            }
            Ok(value) => {
                check(
                    &mut checks,
                    "Admin API and runtime identity",
                    "unknown",
                    "Runtime did not confirm its identity",
                    &format!("Inspect {command} logs before retrying."),
                    value,
                );
                false
            }
            Err(error) => {
                check(
                    &mut checks,
                    "Admin API and runtime identity",
                    if live { "fail" } else { "warn" },
                    error,
                    &format!(
                        "Inspect {} and the selected configuration's Admin API endpoint. No service was started.",
                        crate::host_lifecycle::shell_quote(
                            &root.join("logs/proxy.log").to_string_lossy()
                        )
                    ),
                    Value::Null,
                );
                false
            }
        }
    } else {
        check(
            &mut checks,
            "Admin API and runtime identity",
            "skip",
            "Requires a verified running proxy",
            "",
            Value::Null,
        );
        false
    };
    if admin {
        let result = pipeline(path).await;
        let verdict = result["verdict"].as_str().unwrap_or("unknown").to_owned();
        let no_listeners = result["agents"].as_array().is_some_and(Vec::is_empty);
        check(
            &mut checks,
            "Request pipeline and egress controls",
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
            ("Coord message plane", "/admin/coord/diagnostics"),
            ("Credential store", "/admin/credentials/status"),
            ("Pending approvals", "/admin/approvals"),
            ("Live traffic view", "/admin/traffic/flows"),
        ] {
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
                    if name == "Pending approvals" {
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
                                &format!("Retry {command} approvals; an unavailable list is not an empty queue."),
                                Value::Null,
                            ),
                        }
                        continue;
                    }
                    if name == "Coord message plane" {
                        let connected = value["local_connection"] == "Connected";
                        let next = format!(
                            "Inspect {command} coord status and its current endpoints before sending messages."
                        );
                        check(
                            &mut checks,
                            name,
                            if connected { "pass" } else { "warn" },
                            if connected {
                                "Local NATS connection is connected"
                            } else {
                                "No connected local NATS client observed; saved room records are separate"
                            },
                            if connected { "" } else { &next },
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
                        if name == "Credential store" && status == "warn" {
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
        for name in [
            "Request pipeline and egress controls",
            "Coord message plane",
            "Credential store",
            "Pending approvals",
            "Live traffic view",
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
        match crate::host_lifecycle::operate("list", None).await {
            Ok(value) => {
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
                            crate::host_lifecycle::shell_quote(name)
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
                    "Agent runtimes",
                    if uncertain { "unknown" } else { "pass" },
                    "Current backend observations; stopped agents do not need to be started",
                    if uncertain { &next } else { "" },
                    value,
                );
            }
            Err(error) => check(
                &mut checks,
                "Agent runtimes",
                "unknown",
                error,
                &format!("Inspect {command} agent list and {command} policy show."),
                Value::Null,
            ),
        }
    } else {
        check(
            &mut checks,
            "Agent runtimes",
            "skip",
            "Configuration prerequisite failed",
            "",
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
    json!({"root":root,"checks":checks,"counts":counts,"exit_code":i32::from(failed),
        "verdict":if failed { "fail" } else if counts["warn"].as_u64().unwrap_or(0) > 0 { "warn" } else { "pass" }})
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
            "Virtualization helper",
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
                    "Virtualization helper identity",
                    if warnings.is_empty() { "pass" } else { "warn" },
                    message,
                    if warnings.is_empty() { "" } else { &recovery },
                    identity,
                );
            }
            Ok(_) => check(
                &mut checks,
                "Virtualization helper identity",
                "unknown",
                "Helper returned an incomplete build identity",
                &recovery,
                Value::Null,
            ),
            Err(error) => check(
                &mut checks,
                "Virtualization helper identity",
                "unknown",
                error,
                &recovery,
                Value::Null,
            ),
        }
    } else {
        check(
            &mut checks,
            "Virtualization helper",
            "fail",
            format!("Packaged helper absent at {}", helper.display()),
            &recovery,
            Value::Null,
        );
        check(
            &mut checks,
            "Virtualization helper identity",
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
        "Interactive terminal",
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

fn storage_checks(config: &crate::Config) -> Vec<Value> {
    use std::fs;
    #[cfg(unix)]
    use std::os::fd::AsRawFd;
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
        #[cfg(unix)]
        let free_bytes = {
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
            u64::from(space.f_bavail).saturating_mul(space.f_frsize)
        };
        #[cfg(windows)]
        let free_bytes = safeyolo_host_executor::windows::disk_space(parent)?.0;
        Ok(json!({"enabled":true,"path":path,"bytes":bytes,"free_bytes":free_bytes}))
    })();
    match logs {
        Ok(value) if value["enabled"] == false => check(
            &mut checks,
            "Local logs",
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
                "Local logs",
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
            "Local logs",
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
                "Retained flow store",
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
            "Retained flow store",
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
            "Retained flow store",
            "unknown",
            format!("{}: {error}", path.display()),
            "Inspect the configured flow database and its permissions; doctor did not create or repair it.",
            Value::Null,
        ),
    }
    checks
}

pub(crate) fn show(report: &Value) {
    use crate::{
        cli_spec,
        operator_output::{path, text},
    };
    println!(
        "{}",
        cli_spec::template(
            "doctor",
            "instance",
            &[(
                "path",
                &path(std::path::Path::new(report["root"].as_str().unwrap_or(".")))
            )]
        )
    );
    if let Some(checks) = report["checks"].as_array() {
        for check in checks {
            let status = text(&check["status"]).to_uppercase();
            println!(
                "{}",
                cli_spec::template(
                    "doctor",
                    "row",
                    &[
                        ("status", &status),
                        ("check", &format!("{:<30}", text(&check["name"]))),
                        ("message", &text(&check["message"]))
                    ]
                )
            );
            if check["status"] != "pass" && check["status"] != "skip" && check["next_action"] != ""
            {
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
    }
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

pub(crate) async fn pipeline(config_path: &Path) -> Value {
    let config = match native_config::read(config_path) {
        Ok(config) => config,
        Err(error) => {
            return json!({"verdict":"fail", "findings":[format!("Cannot read proxy settings: {error}")], "agents":[]});
        }
    };
    let mut agents = Vec::new();
    for listener in &config.listeners {
        let mut result = match probe(listener, &config.data_dir().join("agent_token")).await {
            Ok(result) => result,
            Err(error) => {
                json!({"verdict":"fail", "findings":[format!("Pipeline probe unavailable: {error}")]})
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

async fn probe(listener: &crate::AgentListener, token: &Path) -> Result<Value, Error> {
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
    if trace["agent_id"] != agent || trace["request_id"] != request_id {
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
        if step["state"] == "error" {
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
        match step["state"].as_str() {
            Some("evaluated") if step["outcome"].as_str().is_some() => {}
            Some("bypassed") => match step["reason"].as_str() {
                Some("control_disabled" | "policy_disabled") => {}
                Some("prior_response") => {
                    warned = true;
                    let responder = step["details"]["preempted_by"]
                        .as_str()
                        .unwrap_or("an earlier control");
                    findings.push(format!(
                        "{control}: not reached because an earlier response exists ({responder})"
                    ));
                }
                _ => {
                    failed = true;
                    findings.push(format!("{control}: unrecognised bypass reason"));
                }
            },
            Some("not_loaded") => {
                failed = true;
                findings.push(format!("{control}: not loaded"));
            }
            Some("error") => {}
            _ => {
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
        "findings":findings, "steps":steps, "not_loaded":absent})
}

#[cfg(test)]
mod tests;
