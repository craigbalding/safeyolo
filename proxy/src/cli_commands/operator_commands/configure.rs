//! Human configuration over the existing policy and federation owners.
use super::*;
use serde::{Deserialize, Serialize};
use std::{fs, os::unix::fs::OpenOptionsExt};

mod connection;

pub(super) const HELP: &str = safeyolo_proxy::cli_spec::usage::CONFIGURE;

fn label(key: &str) -> &'static str {
    safeyolo_proxy::cli_spec::output("configure")[key]
        .as_str()
        .expect("compiled prompt label")
}
fn human(state: &str, fields: &[(&str, &str)]) -> String {
    safeyolo_proxy::cli_spec::template("configure", state, fields)
}

fn ask(label: &str, default: &str) -> Result<String, Error> {
    let selected_default = default;
    let default = if default.is_empty() {
        String::new()
    } else {
        human("default", &[("value", default)])
    };
    let Some(value) = safeyolo_proxy::terminal_input::prompt(&human(
        "prompt",
        &[("label", label), ("default", &default)],
    ))?
    else {
        return Err(safeyolo_proxy::terminal_input::Cancelled.into());
    };
    if value.eq_ignore_ascii_case("q") {
        return Err(safeyolo_proxy::terminal_input::Cancelled.into());
    }
    Ok(if value.is_empty() {
        selected_default.to_owned()
    } else {
        value
    })
}
fn yes(label: &str, default: bool) -> Result<bool, Error> {
    match safeyolo_proxy::cli_spec::choose(
        "configure",
        "yes",
        &[
            ("label", label),
            ("default_hint", if default { "Y/n" } else { "y/N" }),
        ],
        Some(if default { "y" } else { "n" }),
    )?
    .as_deref()
    {
        Some("y" | "yes") => Ok(true),
        Some(_) => Ok(false),
        None => Err(safeyolo_proxy::terminal_input::Cancelled.into()),
    }
}

fn words(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn strings(value: &Value) -> String {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

fn select(
    label: &str,
    choices: &[Value],
    multiple: bool,
    defaults: &[String],
) -> Result<Vec<Value>, Error> {
    if choices.is_empty() {
        return Err(format!("{label}: no configured identities available; configure agents on their owning instance first").into());
    }
    for (index, choice) in choices.iter().enumerate() {
        println!(
            "{}",
            human(
                "agent",
                &[
                    ("number", &(index + 1).to_string()),
                    ("name", text(&choice["name"]))
                ]
            )
        );
    }
    loop {
        let prompt = human(
            if multiple {
                "select_prompt"
            } else {
                "select_one_prompt"
            },
            &[
                ("label", label),
                (
                    "choices",
                    &(1..=choices.len())
                        .map(|index| index.to_string())
                        .collect::<Vec<_>>()
                        .join("/"),
                ),
            ],
        );
        let Some(answer) = safeyolo_proxy::terminal_input::prompt(&prompt)? else {
            return Err(safeyolo_proxy::terminal_input::Cancelled.into());
        };
        if answer.eq_ignore_ascii_case("q") {
            return Err(safeyolo_proxy::terminal_input::Cancelled.into());
        }
        let selected = if answer.is_empty() {
            defaults.to_vec()
        } else {
            words(&answer)
        };
        let values = selected
            .iter()
            .map(|name| {
                name.parse::<usize>()
                    .ok()
                    .and_then(|index| index.checked_sub(1))
                    .and_then(|index| choices.get(index))
                    .or_else(|| choices.iter().find(|value| value["name"] == *name))
                    .cloned()
            })
            .collect::<Option<Vec<_>>>();
        if let Some(values) = values
            && !values.is_empty()
            && (multiple || values.len() == 1)
            && values
                .iter()
                .map(|value| text(&value["agent_id"]))
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == values.len()
        {
            return Ok(values);
        }
        println!(
            "{}",
            human(
                "select_invalid",
                &[("plural", if multiple { "s" } else { "" })]
            )
        );
    }
}

fn names(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v["name"].as_str().map(str::to_owned))
        .collect()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    schema: String,
    instance_id: String,
    root: PathBuf,
    agents: Vec<Value>,
}

fn identity(root: &Path) -> Result<Identity, Error> {
    let root = root.canonicalize()?;
    let instance_id = fs::read_to_string(root.join("data/instance_id"))?
        .trim()
        .to_owned();
    let agents = host_platform::with_config(root.join("config.toml"), configured_agents)?;
    let identity = Identity {
        schema: "safeyolo.instance-identity/v1".into(),
        instance_id,
        root,
        agents,
    };
    validate_identity(&identity)?;
    Ok(identity)
}

fn validate_identity(identity: &Identity) -> Result<(), Error> {
    if identity.schema != "safeyolo.instance-identity/v1"
        || !identity.instance_id.starts_with("sy-")
        || identity.instance_id.len() != 35
        || !identity.instance_id[3..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
        || !identity.root.is_absolute()
        || identity.agents.iter().any(|a| {
            a["name"]
                .as_str()
                .is_none_or(|n| !host_platform::valid_agent_name(n))
                || a["agent_id"]
                    .as_str()
                    .is_none_or(|id| !safeyolo_proxy::desktop_present::valid_agent_id(id))
        })
    {
        return Err("invalid instance identity handoff".into());
    }
    Ok(())
}

fn read_json_file(path: &Path) -> Result<Value, Error> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn choose_identity(root: &Path, label: &str) -> Result<Identity, Error> {
    let source = label.starts_with("Source");
    println!(
        "{}",
        human(
            if source {
                "source_identity"
            } else {
                "identity"
            },
            &[("label", label)]
        )
    );
    match safeyolo_proxy::cli_spec::choose(
        "configure",
        if source { "source" } else { "identity" },
        &[],
        None,
    )?
    .as_deref()
    {
        Some("1") => return identity(root),
        Some("f") => {}
        _ => return Err(safeyolo_proxy::terminal_input::Cancelled.into()),
    }
    let path = PathBuf::from(ask(&human("identity_file", &[]), "")?);
    if path.is_dir() {
        return identity(&path);
    }
    let selected: Identity = serde_json::from_value(read_json_file(&path)?)?;
    validate_identity(&selected)?;
    // Selecting f explicitly supplies an already trusted public source. The
    // file is data; authority is still established by the current preview.
    Ok(selected)
}

fn lifetime(current: &Value) -> Result<Value, Error> {
    lifetime_label(current, "Authority lifetime")
}
fn lifetime_label(current: &Value, label: &str) -> Result<Value, Error> {
    loop {
        let value = ask(label, current.as_str().unwrap_or("standing"))?;
        if value == "standing" {
            return Ok(Value::Null);
        }
        let parsed = if let Some((number, suffix)) =
            value.split_at_checked(value.len().saturating_sub(1))
        {
            let unit = match suffix {
                "m" => Some(60i64),
                "h" => Some(3600),
                "d" => Some(86400),
                _ => None,
            };
            number
                .parse::<i64>()
                .ok()
                .filter(|n| *n > 0)
                .zip(unit)
                .and_then(|(n, u)| n.checked_mul(u))
                .and_then(|seconds| {
                    time::OffsetDateTime::now_utc().checked_add(time::Duration::seconds(seconds))
                })
                .or_else(|| {
                    time::OffsetDateTime::parse(
                        &value,
                        &time::format_description::well_known::Rfc3339,
                    )
                    .ok()
                })
        } else {
            None
        };
        if let Some(expiry) = parsed.filter(|expiry| *expiry > time::OffsetDateTime::now_utc()) {
            return Ok(json!(
                expiry.format(&time::format_description::well_known::Rfc3339)?
            ));
        }
        println!("Use standing, a positive duration, or a future timestamp with its UTC offset.");
    }
}

fn choose_flags(label: &str, options: &[(&str, &str)], current: &Value) -> Result<Value, Error> {
    println!("{}; select comma-separated names, or none:", safe(label));
    for (name, meaning) in options {
        println!("  {name}: {meaning}");
    }
    let current_selection = strings(current);
    loop {
        let selected = ask(
            label,
            if current.as_array().is_some_and(|v| !v.is_empty()) {
                &current_selection
            } else {
                "none"
            },
        )?;
        if selected == "none" {
            return Ok(json!([]));
        }
        let selected = words(&selected);
        if selected
            .iter()
            .all(|s| options.iter().any(|(name, _)| s == name))
            && selected
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == selected.len()
        {
            return Ok(json!(selected));
        }
        println!("Select listed names or none.");
    }
}

async fn current(root: &Path, approvals: bool, name: &str) -> Result<(Value, Value), Error> {
    let listing = admin(
        root,
        if approvals {
            "/admin/approval-delegations"
        } else {
            "/admin/support-grants"
        },
        Method::GET,
        Value::Null,
    )
    .await?;
    let records = listing[if approvals { "delegations" } else { "grants" }]
        .as_array()
        .ok_or("authority inventory unavailable")?;
    Ok(records
        .iter()
        .find(|v| v["name"] == name)
        .map(|v| {
            (
                v[if approvals { "delegation" } else { "grant" }].clone(),
                v["revision"].clone(),
            )
        })
        .unwrap_or((Value::Null, Value::Null)))
}

fn show_agents(label: &str, agents: &Value) {
    let agents: Vec<_> = agents
        .as_array()
        .into_iter()
        .flatten()
        .map(|a| {
            format!(
                "{} ({})",
                safe(text(&a["name"])),
                safe(text(&a["agent_id"]))
            )
        })
        .collect();
    println!(
        "{label}: {}",
        if agents.is_empty() {
            "none selected".into()
        } else {
            agents.join(", ")
        }
    );
}

fn show_authority(value: &Value) -> Result<(), Error> {
    let report = &value["authority"]["considered"];
    if report.is_null() {
        println!("Authority composition: unavailable; unknown reach is not empty reach.");
        return Ok(());
    }
    println!("Authority composition: {}", safe(text(&report["summary"])));
    for coverage in report["coverage"].as_array().into_iter().flatten() {
        println!(
            "  Owner {}: {}, observed {}, all agents: {}",
            safe(text(&coverage["owner"]["instance_id"])),
            safe(text(&coverage["status"])),
            context_json(&coverage["observed_at"])?,
            context_json(&coverage["all_agents"])?
        );
    }
    for label in ["added", "removed", "remaining", "unresolved_frontier"] {
        if let Some(items) = report[label].as_array() {
            for item in items {
                println!("  {label}: {}", context_json(item)?);
            }
        } else if report.get(label).is_some() {
            println!("  {label}: unknown");
        }
    }
    for label in ["before", "after"] {
        if let Some(control) = report[label].get("common_control")
            && control.as_array().is_some_and(|items| !items.is_empty())
        {
            println!("  {label} reviewer control: {}", context_json(control)?);
        }
    }
    Ok(())
}

pub(super) fn show_record(value: &Value, approvals: bool) -> Result<(), Error> {
    if value.is_null() {
        println!("None configured.");
        return Ok(());
    }
    if approvals {
        show_agents("Reviewers (each can decide alone)", &value["reviewers"]);
        for reviewer in value["reviewers"].as_array().into_iter().flatten() {
            println!(
                "  Reviewer {} owner: {}",
                safe(text(&reviewer["name"])),
                safe(
                    reviewer["instance_id"]
                        .as_str()
                        .unwrap_or("this selected owner")
                )
            );
        }
        show_agents("Beneficiaries", &value["beneficiaries"]);
        println!(
            "Approval scopes: {}\nIssued-permission lifetime: {}\nGateway once: {}",
            context_json(&value["scopes"])?,
            value["grant_seconds"].as_u64().map_or_else(
                || "current worker run (other permission-specific limits still apply)".into(),
                |s| format!("{s} seconds")
            ),
            value["gateway_once"]
        );
    } else {
        println!(
            "Owner: {}\nSupport: {} ({}) on {}",
            safe(text(&value["instance_id"])),
            safe(text(&value["support"]["name"])),
            safe(text(&value["support"]["agent_id"])),
            safe(
                value["support_instance_id"]
                    .as_str()
                    .unwrap_or(text(&value["instance_id"]))
            )
        );
        show_agents("Targets", &value["targets"]);
        println!(
            "Inspection: included\nGuest administration: {}\nExact guest logs: {}\nLifecycle actions: {}\nNotices: {}\nSignal rooms: {}",
            value["guest_admin"],
            strings(&value["guest_logs"]),
            strings(&value["lifecycle"]),
            strings(&value["notifications"]),
            strings(&value["signal_rooms"])
        );
        if value.get("factory_directions").is_some() {
            println!(
                "Factory directions: {}",
                context_json(&value["factory_directions"])?
            );
        }
    }
    println!(
        "Authority lifetime: {}",
        safe(
            value["expires_at"]
                .as_str()
                .unwrap_or("standing until changed or revoked")
        )
    );
    Ok(())
}

fn scope_summary(scope: &Value) -> String {
    match scope["type"].as_str() {
        Some("network_egress") => {
            let actions = scope["actions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|action| match action {
                    "request" => "HTTP requests",
                    "connect" => "TCP connections",
                    other => other,
                })
                .collect::<Vec<_>>()
                .join(" and ");
            let ports = if scope["all_ports"] == true {
                "all ports".into()
            } else {
                scope["ports"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|value| value.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            human(
                "network_scope",
                &[
                    ("actions", &actions),
                    ("host", text(&scope["host"])),
                    ("ports", &ports),
                ],
            )
        }
        Some("credential") => human("credential_scope", &[("host", text(&scope["host"]))]),
        Some("service_authorization") => human(
            "service_scope",
            &[
                ("service", text(&scope["service"])),
                ("capability", text(&scope["capability"])),
                ("account", scope["account"].as_str().unwrap_or("default")),
                ("credential", scope["credential"].as_str().unwrap_or("none")),
                ("resources", &strings(&scope["resources"])),
            ],
        ),
        Some("gateway_route") => human(
            "gateway_scope",
            &[
                ("method", text(&scope["method"])),
                ("path", text(&scope["path"])),
                ("service", text(&scope["service"])),
                ("capability", text(&scope["capability"])),
                (
                    "binding",
                    &scope["binding_id"].as_str().map_or_else(
                        || "no contract binding".into(),
                        |binding| format!("binding {}", safe(binding)),
                    ),
                ),
            ],
        ),
        Some("coord_room") => human(
            "room_scope",
            &[("permissions", &strings(&scope["permissions"]))],
        ),
        _ => context_json(scope).unwrap_or_else(|_| "scope unavailable".into()),
    }
}
fn delegation_summary(value: &Value) -> String {
    if value.is_null() {
        return human("none", &[]);
    }
    format!(
        "{} -> {}; {}",
        names(&value["reviewers"]).join(", "),
        names(&value["beneficiaries"]).join(", "),
        value["scopes"]
            .as_array()
            .into_iter()
            .flatten()
            .map(scope_summary)
            .collect::<Vec<_>>()
            .join("; ")
    )
}
fn decision_preview(value: &Value, approvals: bool) -> Result<(), Error> {
    let after = &value["after"];
    if approvals {
        println!(
            "{}",
            human(
                "approval_review",
                &[
                    ("name", text(&value["name"])),
                    ("before", &delegation_summary(&value["before"]))
                ]
            )
        );
        for reviewer in after["reviewers"].as_array().into_iter().flatten() {
            println!(
                "{}",
                human(
                    "reviewer",
                    &[
                        ("name", text(&reviewer["name"])),
                        (
                            "instance",
                            reviewer["instance_id"].as_str().unwrap_or("this instance")
                        )
                    ]
                )
            );
        }
        for beneficiary in after["beneficiaries"].as_array().into_iter().flatten() {
            println!(
                "{}",
                human("beneficiary", &[("name", text(&beneficiary["name"]))])
            );
        }
        for scope in after["scopes"].as_array().into_iter().flatten() {
            println!("{}", human("scope", &[("scope", &scope_summary(scope))]));
            if scope["type"] == "network_egress" {
                println!("{}", human("http_scope", &[]));
            }
            if scope["type"] == "gateway_route" {
                println!(
                    "{}",
                    human(
                        if after["gateway_once"] == true {
                            "gateway_once"
                        } else {
                            "gateway_remembered"
                        },
                        &[]
                    )
                );
            }
        }
        println!(
            "{}",
            human(
                if after["expires_at"].is_null() {
                    "standing"
                } else {
                    "expiry"
                },
                &[("expiry", text(&after["expires_at"]))]
            )
        );
        if let Some(seconds) = after["grant_seconds"].as_u64() {
            println!(
                "{}",
                human("seconds_lifetime", &[("seconds", &seconds.to_string())])
            );
        } else {
            println!(
                "{}",
                human(
                    "run_lifetime",
                    &[("name", &names(&after["beneficiaries"]).join(", "))]
                )
            );
        }
    } else {
        let guest_admin = if after["guest_admin"] == true {
            "included; reaches target credentials, mounts and delegations"
        } else {
            "not included"
        };
        let scope = if after["guest_admin"] == true {
            "guest administration"
        } else if after["lifecycle"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
        {
            "selected diagnostic inspection and saved-worker control"
        } else {
            "selected diagnostic inspection only"
        };
        println!(
            "{}",
            human(
                "support_review",
                &[
                    ("supporter", text(&after["support"]["name"])),
                    ("targets", &names(&after["targets"]).join(", ")),
                    ("scope", scope),
                    ("guest_admin", guest_admin),
                    (
                        "expiry",
                        after["expires_at"]
                            .as_str()
                            .unwrap_or("standing until changed or revoked")
                    )
                ]
            )
        );
        for field in [
            "guest_logs",
            "lifecycle",
            "notifications",
            "signal_rooms",
            "factory_directions",
        ] {
            if let Some(items) = after[field].as_array().filter(|items| !items.is_empty()) {
                let formatted = if items.iter().all(Value::is_string) {
                    safe(&strings(&after[field]))
                } else {
                    context_json(&after[field])?
                };
                println!("  {}: {}", field.replace('_', " "), formatted);
            }
        }
    }
    let authority = &value["authority"]["considered"];
    if needs_full_authority_in_tier1(authority) {
        show_authority(value)?;
    } else {
        let added = authority["added"].as_array().map_or(0, Vec::len);
        let removed = authority["removed"].as_array().map_or(0, Vec::len);
        if added > 0 || removed > 0 {
            println!("  Authority changes: +{added} / -{removed} effects (press d for details)");
        }
    }
    for warning in value["warnings"].as_array().into_iter().flatten() {
        println!("Review: {}", safe(text(warning)));
    }
    println!(
        "{}",
        human(
            if approvals {
                "choices"
            } else {
                "support_choices"
            },
            &[]
        )
    );
    Ok(())
}

pub(super) fn show_preview(value: &Value, approvals: bool) -> Result<(), Error> {
    println!(
        "{}: {}\nBefore:",
        if approvals {
            "Approval delegation"
        } else {
            "Support grant"
        },
        safe(text(&value["name"]))
    );
    show_record(&value["before"], approvals)?;
    println!("After:");
    show_record(&value["after"], approvals)?;
    for warning in value["warnings"].as_array().into_iter().flatten() {
        println!("Review: {}", safe(text(warning)));
    }
    if let Some(effect) = value["effect"].as_str() {
        println!("{}", safe(effect));
    }
    if let Some(remaining) = value.get("independent_access") {
        println!(
            "Independent access after revocation: {}",
            context_json(remaining)?
        );
    }
    if let Some(revocation) = value["revocation"].as_str() {
        println!("{}", safe(revocation));
    }
    show_authority(value)
}

async fn authority_owners(root: &Path) -> Result<Value, Error> {
    let mut owners = vec![json!({"instance_id":identity(root)?.instance_id,"home":null})];
    safeyolo_proxy::coord_rooms::bootstrap(root)?;
    let conn = safeyolo_proxy::coord_rooms::open(root)?;
    let routes = conn
        .prepare("SELECT name,instance_id FROM coord_federation_homes ORDER BY name")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    if !routes.is_empty() {
        println!(
            "Composition evidence can include these configured owners. A route does not grant disclosure:"
        );
        for (home, instance) in &routes {
            println!("  {}: {}", safe(home), safe(instance));
        }
        for home in words(&ask(
            label("label_additional_owner_route_names_comma_separated_or_none"),
            "none",
        )?) {
            if home == "none" {
                continue;
            }
            let (_, instance) = routes
                .iter()
                .find(|(name, _)| name == &home)
                .ok_or("select a listed owner route")?;
            owners.push(json!({"instance_id":instance,"home":home}));
        }
    }
    Ok(json!({"owners":owners}))
}

async fn apply_preview(
    root: &Path,
    name: &str,
    approvals: bool,
    mut proposal: Value,
) -> Result<(), Error> {
    let base = format!(
        "/admin/{}/{}/",
        if approvals {
            "approval-delegations"
        } else {
            "support-grants"
        },
        encoded(name)
    );
    let field = if approvals { "delegation" } else { "grant" };
    loop {
        let view = admin(
            root,
            &format!("{base}preview"),
            Method::POST,
            proposal.clone(),
        )
        .await?;
        decision_preview(&view, approvals)?;
        loop {
            match safeyolo_proxy::cli_spec::choose("configure", "apply", &[], None)?.as_deref() {
                Some("a") => break,
                Some("d") => show_preview(&view, approvals)?,
                _ => {
                    println!(
                        "{}",
                        human(
                            "cancelled",
                            &[
                                ("kind", if approvals { "delegation" } else { "support" }),
                                (
                                    "command",
                                    &safeyolo_proxy::host_lifecycle::current_instance_command()?
                                ),
                                ("operation", if approvals { "approvals" } else { "support" }),
                                ("name", name)
                            ]
                        )
                    );
                    return Ok(());
                }
            }
        }
        proposal[field] = view["after"].clone();
        proposal[field]["acknowledgment"] = view["acknowledgment"].clone();
        proposal["authority"] = view["authority"].clone();
        match admin(
            root,
            &format!("{base}apply"),
            Method::POST,
            proposal.clone(),
        )
        .await
        {
            Ok(saved) => {
                println!(
                    "{}",
                    human(
                        if approvals {
                            "approval_active"
                        } else {
                            "support_active"
                        },
                        &[("name", name)]
                    )
                );
                if saved["audit_status"]["state"]
                    .as_str()
                    .is_some_and(|state| !matches!(state, "recorded" | "delivered" | "complete"))
                {
                    println!("Audit delivery: {}", context_json(&saved["audit_status"])?);
                }
                return Ok(());
            }
            Err(error) => {
                let Some(refusal) = error
                    .downcast_ref::<native_client::ApiError>()
                    .filter(|e| e.status == 409)
                else {
                    println!(
                        "{}",
                        human(
                            "uncertain",
                            &[
                                (
                                    "command",
                                    &safeyolo_proxy::host_lifecycle::current_instance_command()?
                                ),
                                (
                                    "inspect",
                                    if approvals {
                                        "approvals delegations"
                                    } else {
                                        "support grants"
                                    }
                                )
                            ]
                        )
                    );
                    return Err(error);
                };
                println!(
                    "{}",
                    human(if approvals { "stale" } else { "support_stale" }, &[])
                );
                let (saved, revision) = current(root, approvals, name).await?;
                println!("Current saved authority:");
                show_record(&saved, approvals)?;
                if revision == view["revision"] {
                    println!("{}", human("unchanged_after_refusal", &[]));
                    return Err(error);
                }
                // A conflict response can also describe a transaction failure.
                // Read canonical state, then require a fresh preview and decision.
                // Keep requested durable identities and bindings, never a new name match.
                proposal["expected_revision"] = revision;
                proposal[field]["acknowledgment"] = Value::Null;
                proposal["authority"]["considered"] = Value::Null;
                if refusal.body.get("after").is_some() {
                    show_preview(&refusal.body, approvals)?;
                }
                if !yes(
                    label(
                        "label_prepare_a_new_preview_for_the_same_requested_identities_and_powers",
                    ),
                    false,
                )? {
                    return Ok(());
                }
            }
        }
    }
}

async fn support(root: &Path, name: &str) -> Result<(), Error> {
    let owner = identity(root)?;
    let (mut grant, revision) = current(root, false, name).await?;
    println!(
        "Selected owner {} at {}\nCurrent support grant:",
        safe(&owner.instance_id),
        safe(&owner.root.to_string_lossy())
    );
    show_record(&grant, false)?;
    let source = choose_identity(root, "Support agent's instance root or identity file")?;
    let selected = select(
        label("label_support_agent"),
        &source.agents,
        false,
        &names(&json!([grant["support"]])),
    )?
    .remove(0);
    if grant.is_null() {
        grant = json!({"instance_id":owner.instance_id,"guest_admin":false,"guest_logs":[],"lifecycle":[],"notifications":[],"signal_rooms":[],"expires_at":null,"acknowledgment":null});
    }
    grant["support"] = selected;
    grant
        .as_object_mut()
        .unwrap()
        .shift_remove("support_peer_epoch");
    grant
        .as_object_mut()
        .unwrap()
        .shift_remove("support_instance_id");
    if source.instance_id != owner.instance_id {
        grant["support_instance_id"] = json!(source.instance_id);
        grant["support"]["name"] = json!(ask(
            label("label_owner_side_display_handle_for_this_remote_support_agent"),
            text(&grant["support"]["name"])
        )?);
    }
    grant["targets"] = json!(select(
        label("label_targets_on_the_selected_owner"),
        &owner.agents,
        true,
        &names(&grant["targets"])
    )?);
    println!(
        "Guest administration reaches arbitrary guest commands, guest sudo, target data, writable mounts, credentials, services and existing delegations. Indirect reach can include approval reviewers and other peers."
    );
    grant["guest_admin"] = json!(yes(
        label("label_allow_arbitrary_guest_administration"),
        grant["guest_admin"] == true
    )?);
    let current_paths = strings(&grant["guest_logs"]);
    let paths = ask(
        label(
            "label_exact_absolute_guest_log_paths_comma_separated_or_none_guest_links_can_expose_other_target_accessible_data",
        ),
        if grant["guest_logs"]
            .as_array()
            .is_some_and(|v| !v.is_empty())
        {
            &current_paths
        } else {
            "none"
        },
    )?;
    grant["guest_logs"] = if paths == "none" {
        json!([])
    } else {
        json!(words(&paths))
    };
    grant["lifecycle"] = choose_flags(
        label("label_lifecycle_actions"),
        &[
            ("start_sandbox", "start the saved sandbox"),
            ("start_harness", "start the saved coding harness"),
            ("restart_harness", "restart the coding harness"),
            ("stop_sandbox", "stop the sandbox"),
            ("restart_sandbox", "restart the saved sandbox"),
        ],
        &grant["lifecycle"],
    )?;
    grant["notifications"] = choose_flags(
        label("label_operational_notices"),
        &[
            ("launch_failed", "launch attempt failed"),
            (
                "sandbox_availability",
                "host-observed sandbox availability changed",
            ),
            (
                "control_availability",
                "guest control became available/unavailable",
            ),
            ("sandbox_recovered", "sandbox returned"),
            ("command_exit", "coding command exited"),
            ("command_restart", "coding command restarted"),
            ("command_failed", "coding command failed"),
            ("supervisor_exit", "supervisor exited"),
            ("supervisor_restart", "supervisor restarted"),
            (
                "needs_operator",
                "disclose target-authored material signal summaries and references in selected rooms",
            ),
            (
                "observation_health",
                "owner observation/notification health changed",
            ),
            (
                "guest_incident",
                "host retained a guest kernel or progress incident",
            ),
        ],
        &grant["notifications"],
    )?;
    grant["signal_rooms"] = if grant["notifications"]
        .as_array()
        .unwrap()
        .contains(&json!("needs_operator"))
    {
        println!(
            "needs_operator discloses selected subjects' signal text, references, retained revisions and resolution state in the named rooms. It grants no unrelated signals or room history."
        );
        json!(words(&ask(
            label("label_signal_room_names_comma_separated"),
            &strings(&grant["signal_rooms"])
        )?))
    } else {
        json!([])
    };
    grant["factory_directions"] = factory_directions(root, &owner, &mut grant)?;
    grant["expires_at"] = lifetime(&grant["expires_at"])?;
    grant["acknowledgment"] = Value::Null;
    let authority = authority_owners(root).await?;
    apply_preview(
        root,
        name,
        false,
        json!({"expected_revision":revision,"grant":grant,"authority":authority}),
    )
    .await
}

fn factory_directions(root: &Path, owner: &Identity, grant: &mut Value) -> Result<Value, Error> {
    let directory = root.join("factories");
    let mut approved = Vec::new();
    if directory.try_exists()? {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() && entry.path().join("approved").try_exists()? {
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| "invalid factory name")?;
                let (snapshot, _) = safeyolo_proxy::factory::approved(root, &name)?;
                approved.push((name, snapshot));
            }
        }
    }
    approved.sort_by(|a, b| a.0.cmp(&b.0));
    if approved.is_empty() {
        return Ok(json!([]));
    }
    let mut selected = Vec::new();
    for (name, snapshot) in approved {
        let value = serde_json::to_value(&snapshot)?;
        let old = grant["factory_directions"]
            .as_array()
            .and_then(|v| v.iter().find(|v| v["factory"] == name))
            .cloned()
            .unwrap_or(Value::Null);
        println!(
            "Factory {} → operator-input agent {}",
            safe(&name),
            safe(snapshot.operator_agent())
        );
        let kinds: Vec<_> = value["operator_input"]["types"]
            .as_array()
            .ok_or("approved direction types unavailable")?
            .iter()
            .map(|v| v.as_str().ok_or("invalid direction type"))
            .collect::<Result<_, _>>()?;
        let choices: Vec<_> = kinds
            .iter()
            .map(|kind| {
                (
                    *kind,
                    "publish this approved direction under the support agent's own identity",
                )
            })
            .collect();
        let types = choose_flags(
            label("label_approved_direction_types"),
            &choices,
            &old["types"],
        )?;
        if types.as_array().is_some_and(|v| !v.is_empty()) {
            let target = owner
                .agents
                .iter()
                .find(|v| v["name"] == snapshot.operator_agent())
                .ok_or("factory operator-input agent has no current durable identity")?;
            if !grant["targets"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == target)
            {
                println!(
                    "This selection also requires inspection authority over {} ({}).",
                    safe(text(&target["name"])),
                    safe(text(&target["agent_id"]))
                );
                if !yes(
                    label("label_include_this_exact_operator_input_agent_as_a_target"),
                    false,
                )? {
                    return Err("factory direction selection cancelled".into());
                }
                grant["targets"]
                    .as_array_mut()
                    .unwrap()
                    .push(target.clone());
            }
            selected.push(json!({"factory":name,"snapshot_id":snapshot.id()?,"types":types}));
        }
    }
    Ok(json!(selected))
}

async fn approvals(root: &Path, name: &str) -> Result<(), Error> {
    let owner = identity(root)?;
    let (mut delegation, revision) = current(root, true, name).await?;
    println!(
        "{}",
        human(
            "current_approval",
            &[
                ("name", name),
                (
                    "current",
                    &if delegation.is_null() {
                        human("none", &[])
                    } else {
                        delegation_summary(&delegation)
                    }
                )
            ]
        )
    );
    let source = choose_identity(root, "Reviewers' instance")?;
    let mut reviewers = select(
        label("label_reviewers_each_can_decide_alone"),
        &source.agents,
        true,
        &names(&delegation["reviewers"]),
    )?;
    if source.instance_id != owner.instance_id {
        for reviewer in &mut reviewers {
            reviewer["instance_id"] = json!(source.instance_id);
            reviewer["name"] = json!(ask(
                label("label_local_display_name"),
                text(&reviewer["name"])
            )?);
        }
    }
    let beneficiaries = select(
        label("label_beneficiaries_on_this_instance"),
        &owner.agents,
        true,
        &names(&delegation["beneficiaries"]),
    )?;
    if delegation.is_null() {
        delegation = json!({"scopes":[],"expires_at":null,"grant_seconds":null,"gateway_once":true,"acknowledgment":null});
    }
    delegation["reviewers"] = json!(reviewers);
    delegation["beneficiaries"] = json!(beneficiaries);
    if delegation["scopes"]
        .as_array()
        .is_some_and(|v| !v.is_empty())
        && yes(label("label_keep_these_scopes"), true)?
    {
        // Preserve complete prepared scopes, including definition bindings.
    } else {
        let mut scopes = Vec::new();
        loop {
            scopes.push(approval_scope(root, &delegation["beneficiaries"], name).await?);
            if !yes(label("label_add_another_scope"), false)? {
                break;
            }
        }
        delegation["scopes"] = json!(scopes);
        delegation
            .as_object_mut()
            .unwrap()
            .shift_remove("definition_revisions");
    }
    delegation["expires_at"] = lifetime_label(&delegation["expires_at"], "Delegation lifetime")?;
    let seconds = ask(
        label("label_issued_permission_lifetime"),
        &delegation["grant_seconds"]
            .as_u64()
            .map_or_else(|| "run".into(), |v| v.to_string()),
    )?;
    delegation["grant_seconds"] = if seconds == "run" {
        Value::Null
    } else {
        let seconds = seconds.parse::<u64>()?;
        if seconds == 0 {
            return Err("Issued-permission lifetime must be run or positive seconds.".into());
        }
        json!(seconds)
    };
    if delegation["scopes"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|scope| scope["type"] == "gateway_route")
    {
        let once = ask(
            label("label_gateway_decisions"),
            if delegation["gateway_once"] == true {
                "once"
            } else {
                "remembered"
            },
        )?;
        delegation["gateway_once"] = json!(match once.as_str() {
            "once" => true,
            "remembered" => false,
            _ => return Err("Select once or remembered.".into()),
        });
    }
    delegation["acknowledgment"] = Value::Null;
    let authority = authority_owners(root).await?;
    apply_preview(
        root,
        name,
        true,
        json!({"expected_revision":revision,"delegation":delegation,"authority":authority}),
    )
    .await
}

async fn approval_scope(root: &Path, beneficiaries: &Value, name: &str) -> Result<Value, Error> {
    println!("{}", human("approval_scope", &[]));
    let kind = safeyolo_proxy::cli_spec::choose("configure", "scope", &[], None)?
        .ok_or(safeyolo_proxy::terminal_input::Cancelled)?;
    Ok(match kind.as_str() {
        "n" => {
            let host = ask(label("label_destination_host_or_supported_pattern"), "")?;
            let ports = ask(label("label_destination_ports"), "443")?;
            let all_ports = ports == "all";
            let ports = if all_ports {
                Vec::new()
            } else {
                words(&ports)
                    .iter()
                    .map(|p| p.parse::<u16>())
                    .collect::<Result<Vec<_>, _>>()?
            };
            let actions = words(&ask(label("label_network_actions"), "request,connect")?);
            if actions.is_empty()
                || actions
                    .iter()
                    .any(|action| !matches!(action.as_str(), "request" | "connect"))
            {
                return Err("Select request, connect, or both.".into());
            }
            json!({"type":"network_egress","host":host,"ports":ports,"all_ports":all_ports,"actions":actions})
        }
        "c" | "r" => {
            return pending_scope(root, beneficiaries, kind == "c", name).await;
        }
        "s" => {
            json!({"type":"service_authorization","service":ask(label("label_service"), "")?,"capability":ask(label("label_capability"), "")?,"account":ask(label("label_account"), "default")?,"credential":ask(label("label_credential_name"), "")?,"resources":words(&ask(label("label_resource_paths_comma_separated"), "")?)})
        }
        "g" => {
            json!({"type":"gateway_route","service":ask(label("label_service"), "")?,"capability":ask(label("label_capability"), "")?,"binding_id":match ask(label("label_binding_id"), "none")? { v if v == "none" => Value::Null, v => json!(v) },"method":ask(label("label_http_method"), "GET")?,"path":ask(label("label_request_path"), "/")?})
        }
        _ => return Err("select network, credential, service, gateway or request".into()),
    })
}

async fn pending_scope(
    root: &Path,
    beneficiaries: &Value,
    credential: bool,
    name: &str,
) -> Result<Value, Error> {
    let listed = pending(root, None).await?;
    let entries: Vec<_> = listed["approvals"]
        .as_array()
        .ok_or("pending approval inventory unavailable")?
        .iter()
        .filter(|entry| {
            (!credential || entry["action"]["kind"] == "credential_allow")
                && beneficiaries.as_array().into_iter().flatten().any(|agent| {
                    entry["action"]["agent"] == agent["name"]
                        && entry["action"]["agent_id"] == agent["agent_id"]
                })
        })
        .collect();
    if entries.is_empty() {
        return Err(human("pending_none", &[]).into());
    }
    for (index, entry) in entries.iter().enumerate() {
        println!(
            "{}: {} — {}",
            index + 1,
            safe(text(&entry["agent"])),
            context_json(&entry["summary"])?
        );
    }
    let index = ask(label("label_request_number"), "")?.parse::<usize>()?;
    let entry = index
        .checked_sub(1)
        .and_then(|i| entries.get(i))
        .ok_or("select a listed request number")?;
    let id = entry["approval_id"]
        .as_str()
        .ok_or("canonical approval identity unavailable")?;
    let current = approval(root, id, None).await?;
    if current["status"] != "pending" || current["action"] != entry["action"] {
        return Err(human(
            "pending_changed",
            &[
                (
                    "command",
                    &safeyolo_proxy::host_lifecycle::current_instance_command()?,
                ),
                ("name", name),
            ],
        )
        .into());
    }
    let action = &current["action"];
    println!("{}", human("pending_scope", &[]));
    Ok(match action["kind"].as_str() {
        Some("credential_allow") => {
            json!({"type":"credential","host":action["host"],"fingerprints":action["credentials"]})
        }
        Some("contract_binding") => {
            let choices: serde_json::Map<String, Value> = action["bindings"]
                .as_object()
                .ok_or("contract values unavailable")?
                .iter()
                .map(|(name, value)| (name.clone(), json!([value])))
                .collect();
            json!({"type":"contract_binding","service":action["service"],"capability":action["capability"],"template":action["template"],"bound_values":choices,"grantable_operations":action["grantable_operations"]})
        }
        Some("coord_access") => {
            json!({"type":"coord_room","room_id":action["room_id"],"participants":action["participants"],"permissions":action["permissions"]})
        }
        Some("operator_action")
            if action["action_id"] == safeyolo_proxy::operator_actions::DESKTOP_PRESENT =>
        {
            json!({"type":"desktop_present","run":action["run"],"instance_id":action["instance_id"],"presentation":action["presentation"],"browser_urls":[action["parameters"]["browser_url"]],"any_browser_url":false,"max_ttl_seconds":action["parameters"]["ttl_seconds"],"configuration_revision":action["configuration_revision"]})
        }
        Some("gateway_route") => {
            json!({"type":"gateway_route","service":action["service"],"capability":action["capability"],"binding_id":action["binding_id"],"method":action["method"],"path":action["path"]})
        }
        Some("service_authorize") if action["resources"].is_array() => {
            json!({"type":"service_authorization","service":action["service"],"capability":action["capability"],"account":action["account"],"credential":action["credential"],"resources":action["resources"]})
        }
        Some("network_allow") if action["network_action"].is_string() => {
            json!({"type":"network_egress","host":action["host"],"ports":[action["port"]],"all_ports":false,"actions":[action["network_action"]]})
        }
        _ => {
            return Err(human(
                "pending_unsupported",
                &[(
                    "command",
                    &safeyolo_proxy::host_lifecycle::current_instance_command()?,
                )],
            )
            .into());
        }
    })
}

async fn revoke(root: &Path, name: &str, approvals: bool) -> Result<(), Error> {
    loop {
        let (saved, revision) = current(root, approvals, name).await?;
        if saved.is_null() {
            println!(
                "{}",
                human(
                    if approvals {
                        "absent"
                    } else {
                        "support_absent"
                    },
                    &[("name", name)]
                )
            );
            return Ok(());
        }
        if approvals {
            println!(
                "{}",
                human(
                    "revoke",
                    &[
                        ("name", name),
                        ("reviewers", &names(&saved["reviewers"]).join(", ")),
                        ("beneficiaries", &names(&saved["beneficiaries"]).join(", ")),
                        (
                            "scope",
                            &saved["scopes"]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .map(scope_summary)
                                .collect::<Vec<_>>()
                                .join("; ")
                        )
                    ]
                )
            );
        } else {
            println!(
                "{}",
                human(
                    "support_revoke",
                    &[
                        ("name", name),
                        ("supporter", text(&saved["support"]["name"])),
                        ("targets", &names(&saved["targets"]).join(", ")),
                        (
                            "scope",
                            if saved["guest_admin"] == true {
                                "guest administration including target credentials, mounts and delegations"
                            } else {
                                "diagnostic inspection and selected saved-worker control"
                            }
                        )
                    ]
                )
            );
            let report = admin(
                root,
                &format!("/admin/support-grants/{}/report", encoded(name)),
                Method::POST,
                json!({"owners":authority_owners(root).await?["owners"],"remove":true}),
            )
            .await?;
            show_authority(&report)?;
        }
        if safeyolo_proxy::cli_spec::choose("configure", "revoke", &[], None)?.as_deref()
            != Some("y")
        {
            println!(
                "{}",
                human(
                    if approvals { "kept" } else { "support_kept" },
                    &[("name", name)]
                )
            );
            return Ok(());
        }
        match admin(
            root,
            &format!(
                "/admin/{}/{}/revoke",
                if approvals {
                    "approval-delegations"
                } else {
                    "support-grants"
                },
                encoded(name)
            ),
            Method::POST,
            json!({"expected_revision":revision}),
        )
        .await
        {
            Ok(value) => {
                let pending = value["audit_status"]["state"]
                    .as_str()
                    .is_some_and(|state| !matches!(state, "recorded" | "delivered" | "complete"));
                println!(
                    "{}",
                    human(
                        if approvals && pending {
                            "audit_pending"
                        } else if approvals {
                            "approval_revoked"
                        } else {
                            "support_revoked"
                        },
                        &[("name", name)]
                    )
                );
                return Ok(());
            }
            Err(error)
                if error
                    .downcast_ref::<native_client::ApiError>()
                    .is_some_and(|error| error.status == 409) =>
            {
                eprintln!(
                    "Revocation refused: {}. Read the refreshed authority before deciding again.",
                    safe(&error.to_string())
                );
            }
            Err(error) => {
                println!(
                    "{}",
                    human(
                        "uncertain",
                        &[
                            (
                                "command",
                                &safeyolo_proxy::host_lifecycle::current_instance_command()?
                            ),
                            (
                                "inspect",
                                if approvals {
                                    "approvals delegations"
                                } else {
                                    "support grants"
                                }
                            )
                        ]
                    )
                );
                return Err(error);
            }
        }
    }
}

async fn command_centre(root: &Path, destination: Option<&Path>) -> Result<(), Error> {
    let config_path = host_platform::config_path();
    let settings = native_config::read(&config_path)?;
    let (socket, host, token) =
        safeyolo_proxy::native_client::operator_socket(&config_path).await?;
    let current = safeyolo_proxy::native_client::send_json(
        socket,
        &host,
        "/admin/instance",
        token.trim(),
        Method::GET,
        Value::Null,
        Duration::from_secs(5),
    )
    .await?;
    let expected = fs::read_to_string(root.join("data/instance_id"))?;
    if current["safeyolo_instance_id"].as_str() != Some(expected.trim()) {
        return Err("running owner differs from this root's durable identity; restore the selected owner before exporting a connection".into());
    }
    let events_port = current["command_centre_events"]["port"].as_u64()
        .filter(|port| *port > 0 && *port <= u16::MAX as u64)
        .ok_or("live events are disabled; on this owner set command_centre.enabled=true and restart its proxy before exporting a connection")?;
    let (transport, admin_url, events_url) = if settings
        .native_settings
        .as_ref()
        .ok_or("operator settings unavailable")?
        .command_centre
        .share
        == "tailnet"
    {
        let publication: Value = serde_json::from_slice(&fs::read(
            root.join("data/command-centre-tailnet-status.json"),
        )?)?;
        if publication["state"] != "healthy" {
            return Err("this owner's Tailnet publication is unavailable; inspect its command-centre sharing configuration and restart before exporting".into());
        }
        (
            "tailnet",
            publication["admin_url"]
                .as_str()
                .ok_or("published Admin URL unavailable")?
                .to_owned(),
            publication["events_url"]
                .as_str()
                .ok_or("published Events URL unavailable")?
                .to_owned(),
        )
    } else {
        (
            "loopback",
            format!("http://{host}"),
            format!("ws://127.0.0.1:{events_port}/admin/events"),
        )
    };
    println!("Owning instance: {}", safe(expected.trim()));
    println!(
        "Owning root: {}",
        safe(&root.canonicalize()?.to_string_lossy())
    );
    println!("Admin URL: {}", safe(&admin_url));
    println!("Events URL: {}", safe(&events_url));
    println!(
        "Transport: {transport}. The Admin read authenticated this owner; live event delivery and support authority require their own checks."
    );
    if let Some(destination) = destination {
        let mut handoff = json!({"schema":"safeyolo.command-centre-connection/v1",
            "friendly_name":root.file_name().and_then(|name| name.to_str()).unwrap_or("SafeYolo"),
            "admin_url":admin_url,"events_url":events_url,"instance_id":expected.trim(),
            "owner_root":root.canonicalize()?,"token":token.trim(),"transport":transport});
        let serialized = serde_json::to_vec_pretty(&handoff);
        safeyolo_proxy::credentials::wipe_json(&mut handoff);
        let bytes = zeroize::Zeroizing::new(serialized?);
        write_new(destination, &bytes)?;
        println!(
            "Private operator connection handoff saved to {}. It contains full Admin access to this owner. Import Connection File in Command Centre reviews the pinned owner before connecting. Transfer only through your authenticated administrative channel.",
            safe(&destination.to_string_lossy())
        );
    }
    Ok(())
}

async fn commander_qr(root: &Path, pair: bool) -> Result<(), Error> {
    let owner = super::admin(root, "/admin/instance", Method::GET, Value::Null).await?;
    let config = native_config::read(&host_platform::config_path())?;
    let mut profile = safeyolo_proxy::command_centre::Host::from_config(&config)?
        .ok_or("Installed instance identity unavailable.")?
        .tailnet_profile()?;
    if owner["safeyolo_instance_id"] != profile["instance_id"] {
        return Err("The running instance differs from the selected Commander profile.".into());
    }
    if pair {
        // Device sessions use the Commander listener, separate from host Admin.
        let events = text(&profile["events_url"]);
        let endpoint = events
            .strip_prefix("wss://")
            .and_then(|host| host.strip_suffix("/admin/events"))
            .ok_or("Published Commander listener URL unavailable.")?;
        profile["admin_url"] = json!(format!("https://{endpoint}/"));
        let invite = safeyolo_proxy::command_centre::devices::invite(&config.data_dir())?;
        profile["pairing_invite"] = json!(invite.as_str());
    }
    let qr = qrcode::QrCode::new(serde_json::to_vec(&profile)?)?;
    println!(
        "Scan in Android Commander for {} at {}.",
        safe(text(&profile["instance_id"])),
        safe(text(&profile["admin_url"]))
    );
    let rendered = qr
        .render::<qrcode::render::unicode::Dense1x2>()
        .quiet_zone(true)
        .build();
    for row in rendered.lines() {
        println!("\x1b[30;107m{row}\x1b[0m");
    }
    Ok(())
}

async fn run_inner(root: &Path, arguments: &[String]) -> Result<(), Error> {
    match arguments
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["--help"] => {
            println!("{HELP}");
            Ok(())
        }
        ["identity", file] => {
            let selected = identity(root)?;
            write_new(Path::new(file), &serde_json::to_vec_pretty(&selected)?)?;
            println!(
                "Public identity handoff saved to {} for {} at {}. Transfer through an authenticated administrative channel.",
                safe(file),
                safe(&selected.instance_id),
                safe(&selected.root.to_string_lossy())
            );
            Ok(())
        }
        ["command-centre"] => command_centre(root, None).await,
        ["command-centre", file] => command_centre(root, Some(Path::new(file))).await,
        ["commander-qr"] => commander_qr(root, false).await,
        ["commander-pair"] => commander_qr(root, true).await,
        ["commander-devices"] => {
            let config = native_config::read(&host_platform::config_path())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&safeyolo_proxy::command_centre::devices::list(
                    &config.data_dir()
                )?)?
            );
            Ok(())
        }
        ["commander-revoke", id] => {
            let config = native_config::read(&host_platform::config_path())?;
            if !safeyolo_proxy::command_centre::devices::revoke(&config.data_dir(), id)? {
                return Err("Commander device not found.".into());
            }
            println!("Commander device revoked.");
            Ok(())
        }
        ["connection"] => connection::run(root).await,
        ["support", name] => {
            validate_name(name)?;
            support(root, name).await
        }
        ["approvals", name] => {
            validate_name(name)?;
            approvals(root, name).await
        }
        ["revoke-support", name] => {
            validate_name(name)?;
            revoke(root, name, false).await
        }
        ["revoke-approvals", name] => {
            validate_name(name)?;
            revoke(root, name, true).await
        }
        _ => Err(HELP.into()),
    }
}

pub(super) async fn run(root: &Path, args: &[String]) -> Result<(), Error> {
    match run_inner(root, args).await {
        Err(error)
            if error
                .downcast_ref::<safeyolo_proxy::terminal_input::Cancelled>()
                .is_some() =>
        {
            let operation = args.first().map(String::as_str).unwrap_or("connection");
            let name = args.get(1).map(String::as_str).unwrap_or("");
            if operation == "connection" {
                println!(
                    "{}",
                    safeyolo_proxy::cli_spec::template(
                        "connection",
                        "cancelled_step",
                        &[(
                            "command",
                            &safeyolo_proxy::host_lifecycle::current_instance_command()?
                        )]
                    )
                );
                return Ok(());
            }
            println!(
                "{}",
                human(
                    "cancelled",
                    &[
                        (
                            "kind",
                            if operation.contains("approvals") {
                                "delegation"
                            } else {
                                "support"
                            }
                        ),
                        (
                            "command",
                            &safeyolo_proxy::host_lifecycle::current_instance_command()?
                        ),
                        ("operation", operation),
                        ("name", name)
                    ]
                )
            );
            Ok(())
        }
        result => result,
    }
}

fn needs_full_authority_in_tier1(authority: &Value) -> bool {
    let coverage_complete = authority["coverage"]
        .as_array()
        .is_some_and(|items| !items.is_empty() && items.iter().all(|c| c["status"] == "current"));
    let unresolved = !coverage_complete
        || !authority["unresolved_frontier"].is_array()
        || authority["unresolved_frontier"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
        || !authority["added"].is_array();
    let common_control = !authority["after"]["common_control"].is_array()
        || authority["after"]["common_control"]
            .as_array()
            .is_some_and(|items| !items.is_empty());
    unresolved || common_control
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_coverage_with_existing_remaining_facts_stays_concise_in_tier1() {
        let authority = json!({
            "coverage": [{"owner": {"instance_id": "sy-1"}, "status": "current"}],
            "unresolved_frontier": [],
            "added": [{"fact_id": "a"}],
            "remaining": [{"fact_id": "r1"}, {"fact_id": "r2"}],
            "after": {"common_control": []}
        });
        assert!(!needs_full_authority_in_tier1(&authority));
    }

    #[test]
    fn unavailable_unresolved_incomplete_or_common_control_surfaces_in_tier1() {
        assert!(needs_full_authority_in_tier1(&Value::Null));
        assert!(needs_full_authority_in_tier1(&json!({})));

        let empty_coverage = json!({
            "coverage": [],
            "unresolved_frontier": [],
            "added": [],
            "after": {"common_control": []}
        });
        assert!(needs_full_authority_in_tier1(&empty_coverage));

        let budget_exhausted = json!({
            "coverage": [{"owner": {"instance_id": "sy-1"}, "status": "current"}],
            "unresolved_frontier": [],
            "added": null,
            "after": {"common_control": []}
        });
        assert!(needs_full_authority_in_tier1(&budget_exhausted));

        let missing_common_control = json!({
            "coverage": [{"owner": {"instance_id": "sy-1"}, "status": "current"}],
            "unresolved_frontier": [],
            "added": [],
            "after": {}
        });
        assert!(needs_full_authority_in_tier1(&missing_common_control));

        let stale_owner = json!({
            "coverage": [{"owner": {"instance_id": "sy-1"}, "status": "unreachable"}],
            "unresolved_frontier": [],
            "added": [],
            "after": {"common_control": []}
        });
        assert!(needs_full_authority_in_tier1(&stale_owner));

        let frontier = json!({
            "coverage": [{"owner": {"instance_id": "sy-1"}, "status": "current"}],
            "unresolved_frontier": ["sy-2: referenced owner is unselected"],
            "added": [],
            "after": {"common_control": []}
        });
        assert!(needs_full_authority_in_tier1(&frontier));

        let conflict = json!({
            "coverage": [{"owner": {"instance_id": "sy-1"}, "status": "current"}],
            "unresolved_frontier": [],
            "added": [],
            "after": {"common_control": [{"controller": "codey", "reviewer": "laya", "beneficiary": "dron"}]}
        });
        assert!(needs_full_authority_in_tier1(&conflict));
    }
}
