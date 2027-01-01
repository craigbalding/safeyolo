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

fn format_duration_seconds(seconds: u64) -> String {
    if seconds.is_multiple_of(86_400) && seconds >= 86_400 {
        let days = seconds / 86_400;
        if days == 1 {
            "1 day".into()
        } else {
            format!("{days} days")
        }
    } else if seconds.is_multiple_of(3_600) && seconds >= 3_600 {
        let hours = seconds / 3_600;
        if hours == 1 {
            "1 hour".into()
        } else {
            format!("{hours} hours")
        }
    } else if seconds.is_multiple_of(60) && seconds >= 60 {
        let mins = seconds / 60;
        if mins == 1 {
            "1 minute".into()
        } else {
            format!("{mins} minutes")
        }
    } else if seconds == 1 {
        "1 second".into()
    } else {
        format!("{seconds} seconds")
    }
}

fn format_agent_list(agents: &Value) -> String {
    let items: Vec<String> = agents
        .as_array()
        .into_iter()
        .flatten()
        .map(|a| {
            let name = a["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| a["agent_id"].as_str())
                .unwrap_or("unknown");
            if let Some(inst) = a["instance_id"].as_str().filter(|s| !s.is_empty()) {
                format!("{}@{}", safe(name), safe(inst))
            } else {
                safe(name)
            }
        })
        .collect();
    if items.is_empty() {
        "none".into()
    } else {
        items.join(", ")
    }
}

fn format_factory_directions(directions: &Value) -> Option<String> {
    if directions.is_null() {
        return None;
    }
    if let Some(items) = directions.as_array() {
        if items.is_empty() {
            return None;
        }
        let parts: Vec<String> = items
            .iter()
            .map(|entry| {
                let factory = entry["factory"]
                    .as_str()
                    .or_else(|| entry["name"].as_str())
                    .unwrap_or("factory");
                let raw_kinds = if entry.get("types").is_some() {
                    &entry["types"]
                } else {
                    &entry["directions"]
                };
                let kinds = strings(raw_kinds);
                if kinds.is_empty() {
                    safe(factory)
                } else {
                    format!("{} ({})", safe(factory), safe(&kinds))
                }
            })
            .collect();
        return Some(parts.join("; "));
    }
    if let Some(obj) = directions.as_object() {
        if obj.is_empty() {
            return None;
        }
        let parts: Vec<String> = obj
            .iter()
            .map(|(k, v)| {
                let detail = strings(v);
                if detail.is_empty() {
                    safe(k)
                } else {
                    format!("{} ({})", safe(k), safe(&detail))
                }
            })
            .collect();
        return Some(parts.join("; "));
    }
    None
}

fn format_compact_value(value: &Value) -> String {
    match value {
        Value::Null => "none".into(),
        Value::String(s) => safe(s),
        Value::Bool(b) => if *b { "yes" } else { "no" }.into(),
        Value::Number(n) => n.to_string(),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(format_compact_value).collect();
            if parts.is_empty() {
                "none".into()
            } else {
                parts.join(", ")
            }
        }
        Value::Object(map) => {
            let parts: Vec<String> = map
                .iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| {
                    format!(
                        "{}: {}",
                        safe(&k.replace('_', " ")),
                        format_compact_value(v)
                    )
                })
                .collect();
            if parts.is_empty() {
                "none".into()
            } else {
                parts.join(", ")
            }
        }
    }
}

fn show_authority(value: &Value) -> Result<(), Error> {
    let report = &value["authority"]["considered"];
    if report.is_null() {
        println!("Authority composition: unavailable.");
        return Ok(());
    }
    let labels = super::principal_label_map(value);
    let local_owner = report["coverage"]
        .as_array()
        .and_then(|c| c.first())
        .and_then(|c| c["owner"]["instance_id"].as_str());
    println!("Authority composition: {}", safe(text(&report["summary"])));
    for coverage in report["coverage"].as_array().into_iter().flatten() {
        let owner = safe(text(&coverage["owner"]["instance_id"]));
        let status = safe(text(&coverage["status"]));
        let observed =
            safeyolo_proxy::operator_output::format_unix_millis(&coverage["observed_at"])
                .unwrap_or_else(|| "unknown".into());
        println!("  Owner {owner}: {status} (observed {observed})");
    }
    for (heading, key) in [
        ("Added", "added"),
        ("Removed", "removed"),
        ("Unchanged", "remaining"),
        ("Unresolved frontier", "unresolved_frontier"),
    ] {
        if let Some(items) = report[key].as_array() {
            if items.is_empty() {
                continue;
            }
            for item in items {
                let raw_summary = item["explanation"]
                    .as_str()
                    .or_else(|| item.as_str())
                    .map(safe)
                    .unwrap_or_else(|| format_compact_value(item));
                let summary = super::replace_principal_uuids(&raw_summary, local_owner, &labels);
                println!("  {heading}: {summary}");
            }
        } else if report.get(key).is_some() {
            println!("  {heading}: incomplete (evaluation budget reached)");
        }
    }
    for (heading, key) in [("Before", "before"), ("After", "after")] {
        if let Some(items) = report[key]["common_control"].as_array()
            && !items.is_empty()
        {
            for conflict in items {
                let controller =
                    super::format_principal_ref(&conflict["controller"], local_owner, &labels);
                let reviewer =
                    super::format_principal_ref(&conflict["reviewer"], local_owner, &labels);
                let beneficiary =
                    super::format_principal_ref(&conflict["beneficiary"], local_owner, &labels);
                println!(
                    "  {heading} reviewer conflict: {controller} controls both reviewer {reviewer} and beneficiary {beneficiary}"
                );
            }
        }
    }
    Ok(())
}

pub(super) fn format_record(value: &Value, approvals: bool, indent: &str) -> Result<String, Error> {
    use std::fmt::Write;
    let mut out = String::new();
    if value.is_null() {
        let _ = writeln!(out, "{indent}None configured.");
        return Ok(out);
    }
    if approvals {
        let _ = writeln!(
            out,
            "{indent}Reviewers: {}",
            format_agent_list(&value["reviewers"])
        );
        let _ = writeln!(
            out,
            "{indent}Beneficiaries: {}",
            format_agent_list(&value["beneficiaries"])
        );
        let scopes: Vec<String> = value["scopes"]
            .as_array()
            .into_iter()
            .flatten()
            .map(scope_summary)
            .collect();
        let _ = writeln!(
            out,
            "{indent}Scopes: {}",
            if scopes.is_empty() {
                "none".into()
            } else {
                scopes.join("; ")
            }
        );
        let lifetime = value["grant_seconds"]
            .as_u64()
            .map(format_duration_seconds)
            .unwrap_or_else(|| "current worker run".into());
        let _ = writeln!(out, "{indent}Issued-permission lifetime: {lifetime}");
        let gateway_mode = if value["gateway_once"] == true {
            "one use"
        } else {
            "remembered within delegation limits"
        };
        let _ = writeln!(out, "{indent}Gateway decisions: {gateway_mode}");
    } else {
        let support_name = value["support"]["name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| value["support"]["agent_id"].as_str())
            .unwrap_or("unknown");
        let owner = value["instance_id"].as_str().unwrap_or("");
        let support_label = match value["support_instance_id"]
            .as_str()
            .filter(|s| !s.is_empty() && *s != owner)
        {
            Some(remote) => format!("{}@{}", safe(support_name), safe(remote)),
            None => safe(support_name),
        };
        let _ = writeln!(
            out,
            "{indent}Access: {support_label} -> {}",
            format_agent_list(&value["targets"])
        );
        let guest_admin = value["guest_admin"] == true;
        let _ = writeln!(
            out,
            "{indent}Guest administration: {}",
            if guest_admin { "yes" } else { "no" }
        );
        let logs = strings(&value["guest_logs"]);
        if !logs.is_empty() {
            let _ = writeln!(out, "{indent}Guest logs: {}", safe(&logs));
        }
        let lifecycle = strings(&value["lifecycle"]);
        let _ = writeln!(
            out,
            "{indent}Lifecycle: {}",
            if lifecycle.is_empty() {
                "none".into()
            } else {
                safe(&lifecycle)
            }
        );
        let notices = strings(&value["notifications"]);
        if !notices.is_empty() {
            let _ = writeln!(out, "{indent}Notices: {}", safe(&notices));
        }
        let rooms = strings(&value["signal_rooms"]);
        if !rooms.is_empty() {
            let _ = writeln!(out, "{indent}Signal rooms: {}", safe(&rooms));
        }
        if let Some(directions) = format_factory_directions(&value["factory_directions"]) {
            let _ = writeln!(out, "{indent}Factory directions: {directions}");
        }
    }
    let _ = writeln!(
        out,
        "{indent}Expires: {}",
        safe(
            value["expires_at"]
                .as_str()
                .unwrap_or("never (until revoked)")
        )
    );
    Ok(out)
}

pub(super) fn show_record(value: &Value, approvals: bool) -> Result<(), Error> {
    print!("{}", format_record(value, approvals, "")?);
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
        _ => format_compact_value(scope),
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
fn try_decision_record(value: &Value) -> Option<safeyolo_proxy::decision_record::DecisionRecord> {
    value
        .get("decision_record")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
}

fn decision_preview(value: &Value, approvals: bool) -> Result<(), Error> {
    if let Some(record) = try_decision_record(value) {
        safeyolo_proxy::operator_output::decision_tier1(&record);
        return Ok(());
    }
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
                let formatted = if field == "factory_directions" {
                    format_factory_directions(&after[field])
                        .unwrap_or_else(|| format_compact_value(&after[field]))
                } else if items.iter().all(Value::is_string) {
                    safe(&strings(&after[field]))
                } else {
                    format_compact_value(&after[field])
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
    if let Some(record) = try_decision_record(value) {
        safeyolo_proxy::operator_output::decision_tier2(&record);
        return Ok(());
    }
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
        let mut buf = String::new();
        super::render_independent_access(&mut buf, remaining);
        print!("{buf}");
    }
    if let Some(revocation) = value["revocation"].as_str() {
        println!("{}", safe(revocation));
    }
    show_authority(value)
}

fn configured_remote_routes(root: &Path) -> Result<Vec<(String, String)>, Error> {
    safeyolo_proxy::coord_rooms::bootstrap(root)?;
    let conn = safeyolo_proxy::coord_rooms::open(root)?;
    let routes = conn
        .prepare("SELECT name,instance_id FROM coord_federation_homes ORDER BY name")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(routes)
}

fn resolve_authority_owners(
    root: &Path,
    owner: &Identity,
    referenced_instances: &[&str],
    explicit_routes: &[String],
) -> Result<Value, Error> {
    let mut owners = vec![json!({"instance_id": owner.instance_id, "home": null})];
    let mut seen_ids = std::collections::BTreeSet::from([owner.instance_id.clone()]);
    let routes = configured_remote_routes(root)?;

    // Auto-include remote owners explicitly referenced by the grant or delegation.
    for (home, instance_id) in &routes {
        if referenced_instances.iter().any(|id| id == instance_id)
            && seen_ids.insert(instance_id.clone())
        {
            owners.push(json!({"instance_id": instance_id, "home": home}));
        }
    }

    // Include any remote routes explicitly requested via --include-remote or edit menu.
    for route_name in explicit_routes {
        let Some((home, instance_id)) = routes.iter().find(|(name, _)| name == route_name) else {
            return Err(format!(
                "Unknown remote owner route \"{route_name}\". Configure federated routes first."
            )
            .into());
        };
        if seen_ids.insert(instance_id.clone()) {
            owners.push(json!({"instance_id": instance_id, "home": home}));
        }
    }

    Ok(json!({"owners": owners}))
}

fn load_identity_from_path(path: &Path) -> Result<Identity, Error> {
    if path.is_dir() {
        return identity(path);
    }
    let selected: Identity = serde_json::from_value(read_json_file(path)?)?;
    validate_identity(&selected)?;
    Ok(selected)
}

fn resolve_agents_by_spec(
    choices: &[Value],
    spec: &str,
    multiple: bool,
) -> Result<Vec<Value>, Error> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("Agent selection cannot be empty.".into());
    }
    if multiple && trimmed.eq_ignore_ascii_case("all") {
        if choices.is_empty() {
            return Err("No configured agents available on this instance.".into());
        }
        return Ok(choices.to_vec());
    }
    let tokens = prompt_kit::split_tokens(trimmed);
    if !multiple && tokens.len() != 1 {
        return Err("Select exactly one agent.".into());
    }
    let mut out = Vec::with_capacity(tokens.len());
    let mut seen = std::collections::BTreeSet::new();
    for token in tokens {
        let Some(agent) = choices.iter().find(|c| c["name"] == token) else {
            let available: Vec<&str> = choices.iter().filter_map(|c| c["name"].as_str()).collect();
            return Err(format!(
                "Unknown agent \"{token}\". Available: {}",
                if available.is_empty() {
                    "(none)".into()
                } else {
                    available.join(", ")
                }
            )
            .into());
        };
        let id = text(&agent["agent_id"]).to_owned();
        if seen.insert(id) {
            out.push(agent.clone());
        }
    }
    Ok(out)
}

fn parse_network_scope_spec(spec: &str) -> Result<Value, Error> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("Network scope cannot be empty.".into());
    }
    let (host_port, actions_part) = match trimmed.split_once('/') {
        Some((hp, acts)) => (hp, Some(acts)),
        None => (trimmed, None),
    };
    let host_port = host_port.trim();
    let (host, ports_part) = if let Some(rest) = host_port.strip_prefix('[') {
        let Some((h, after)) = rest.split_once(']') else {
            return Err(format!("Unclosed IPv6 host bracket in network scope \"{spec}\".").into());
        };
        let ports = match after.trim() {
            "" => None,
            s => Some(
                s.strip_prefix(':')
                    .ok_or_else(|| {
                        format!("Invalid host/port syntax in network scope \"{spec}\".")
                    })?
                    .trim(),
            ),
        };
        (h.trim(), ports)
    } else {
        match host_port.split_once(':') {
            Some((h, p)) => (h.trim(), Some(p.trim())),
            None => (host_port, None),
        }
    };
    if host.is_empty() {
        return Err(format!("Missing host in network scope \"{spec}\".").into());
    }
    let (all_ports, ports) = match ports_part {
        None | Some("") => (false, vec![443u16]),
        Some(p) if p.eq_ignore_ascii_case("all") => (true, Vec::new()),
        Some(p) => {
            let mut parsed = Vec::new();
            for item in p.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let port = item
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid port \"{item}\" in network scope \"{spec}\"."))?;
                parsed.push(port);
            }
            if parsed.is_empty() {
                return Err(format!("No ports specified in network scope \"{spec}\".").into());
            }
            (false, parsed)
        }
    };
    let actions: Vec<String> = match actions_part {
        None | Some("") => vec!["request".into(), "connect".into()],
        Some(a) => a
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
    };
    if actions.is_empty()
        || actions
            .iter()
            .any(|action| !matches!(action.as_str(), "request" | "connect"))
    {
        return Err(format!(
            "Network scope actions must be request, connect, or both (got \"{spec}\")."
        )
        .into());
    }
    Ok(json!({
        "type": "network_egress",
        "host": host,
        "ports": ports,
        "all_ports": all_ports,
        "actions": actions
    }))
}

#[derive(Default, Debug)]
struct SupportArgs {
    from: Option<String>,
    from_instance: Option<PathBuf>,
    to: Option<String>,
    preset: Option<prompt_kit::AccessPreset>,
    guest_admin: Option<bool>,
    guest_logs: Option<String>,
    lifecycle: Option<String>,
    notices: Option<String>,
    signal_rooms: Option<String>,
    expires: Option<String>,
    include_remote: Vec<String>,
    yes: bool,
    dry_run: bool,
    json: bool,
}

impl SupportArgs {
    fn parse(args: &[String]) -> Result<(String, Self), Error> {
        let mut parsed = Self {
            json: safeyolo_proxy::operator_output::json_requested(),
            ..Self::default()
        };
        let mut name: Option<String> = None;
        let mut i = 0usize;
        while i < args.len() {
            let arg = args[i].as_str();
            let (flag, inline) = match arg.split_once('=') {
                Some((f, v)) if f.starts_with("--") => (f, Some(v)),
                _ => (arg, None),
            };
            let take_value =
                |i: &mut usize, inline: Option<&str>, flag: &str| -> Result<String, Error> {
                    if let Some(v) = inline {
                        return Ok(v.to_owned());
                    }
                    *i += 1;
                    args.get(*i)
                        .cloned()
                        .ok_or_else(|| format!("{flag} requires a value.").into())
                };
            match flag {
                "--json" => parsed.json = true,
                "--yes" => parsed.yes = true,
                "--dry-run" => parsed.dry_run = true,
                "--guest-admin" => {
                    if parsed.guest_admin == Some(false) {
                        return Err("Choose one of --guest-admin, --no-guest-admin.".into());
                    }
                    parsed.guest_admin = Some(true);
                }
                "--no-guest-admin" => {
                    if parsed.guest_admin == Some(true) {
                        return Err("Choose one of --guest-admin, --no-guest-admin.".into());
                    }
                    parsed.guest_admin = Some(false);
                }
                "--from" => parsed.from = Some(take_value(&mut i, inline, flag)?),
                "--from-instance" => {
                    parsed.from_instance = Some(PathBuf::from(take_value(&mut i, inline, flag)?))
                }
                "--to" => parsed.to = Some(take_value(&mut i, inline, flag)?),
                "--preset" => {
                    let raw = take_value(&mut i, inline, flag)?;
                    parsed.preset =
                        Some(prompt_kit::parse_preset_token(&raw).ok_or_else(|| {
                            format!(
                                "Unknown --preset \"{raw}\". Use view, restart, full, or custom."
                            )
                        })?);
                }
                "--guest-logs" => parsed.guest_logs = Some(take_value(&mut i, inline, flag)?),
                "--lifecycle" => parsed.lifecycle = Some(take_value(&mut i, inline, flag)?),
                "--notices" => parsed.notices = Some(take_value(&mut i, inline, flag)?),
                "--signal-rooms" => parsed.signal_rooms = Some(take_value(&mut i, inline, flag)?),
                "--expires" => parsed.expires = Some(take_value(&mut i, inline, flag)?),
                "--include-remote" => {
                    parsed
                        .include_remote
                        .push(take_value(&mut i, inline, flag)?);
                }
                other if other.starts_with('-') => {
                    return Err(format!("Unknown option for configure support: {other}.").into());
                }
                positional => {
                    if name.is_some() {
                        return Err(format!(
                            "Unexpected positional argument \"{positional}\" for configure support."
                        )
                        .into());
                    }
                    name = Some(positional.to_owned());
                }
            }
            i += 1;
        }
        if parsed.yes && parsed.dry_run {
            return Err("Choose one of --yes, --dry-run.".into());
        }
        if parsed.from_instance.is_some() && parsed.from.is_none() {
            return Err("--from-instance requires --from AGENT.".into());
        }
        let name = name.ok_or("configure support requires a grant NAME.")?;
        validate_name(&name)?;
        Ok((name, parsed))
    }

    fn has_explicit_access_flags(&self) -> bool {
        self.guest_admin.is_some()
            || self.guest_logs.is_some()
            || self.lifecycle.is_some()
            || self.notices.is_some()
            || self.signal_rooms.is_some()
    }

    fn has_access_override(&self) -> bool {
        self.preset.is_some() || self.has_explicit_access_flags()
    }
}

#[derive(Default, Debug)]
struct ApprovalsArgs {
    reviewer: Option<String>,
    reviewer_instance: Option<PathBuf>,
    beneficiary: Option<String>,
    scope_network: Vec<String>,
    expires: Option<String>,
    grant_seconds: Option<String>,
    gateway_once: Option<bool>,
    include_remote: Vec<String>,
    yes: bool,
    dry_run: bool,
    json: bool,
}

impl ApprovalsArgs {
    fn parse(args: &[String]) -> Result<(String, Self), Error> {
        let mut parsed = Self {
            json: safeyolo_proxy::operator_output::json_requested(),
            ..Self::default()
        };
        let mut name: Option<String> = None;
        let mut i = 0usize;
        while i < args.len() {
            let arg = args[i].as_str();
            let (flag, inline) = match arg.split_once('=') {
                Some((f, v)) if f.starts_with("--") => (f, Some(v)),
                _ => (arg, None),
            };
            let take_value =
                |i: &mut usize, inline: Option<&str>, flag: &str| -> Result<String, Error> {
                    if let Some(v) = inline {
                        return Ok(v.to_owned());
                    }
                    *i += 1;
                    args.get(*i)
                        .cloned()
                        .ok_or_else(|| format!("{flag} requires a value.").into())
                };
            match flag {
                "--json" => parsed.json = true,
                "--yes" => parsed.yes = true,
                "--dry-run" => parsed.dry_run = true,
                "--gateway-once" => {
                    if parsed.gateway_once == Some(false) {
                        return Err("Choose one of --gateway-once, --gateway-remembered.".into());
                    }
                    parsed.gateway_once = Some(true);
                }
                "--gateway-remembered" => {
                    if parsed.gateway_once == Some(true) {
                        return Err("Choose one of --gateway-once, --gateway-remembered.".into());
                    }
                    parsed.gateway_once = Some(false);
                }
                "--reviewer" => parsed.reviewer = Some(take_value(&mut i, inline, flag)?),
                "--reviewer-instance" => {
                    parsed.reviewer_instance =
                        Some(PathBuf::from(take_value(&mut i, inline, flag)?))
                }
                "--beneficiary" => parsed.beneficiary = Some(take_value(&mut i, inline, flag)?),
                "--scope-network" => {
                    parsed.scope_network.push(take_value(&mut i, inline, flag)?);
                }
                "--expires" => parsed.expires = Some(take_value(&mut i, inline, flag)?),
                "--grant-seconds" => parsed.grant_seconds = Some(take_value(&mut i, inline, flag)?),
                "--include-remote" => {
                    parsed
                        .include_remote
                        .push(take_value(&mut i, inline, flag)?);
                }
                other if other.starts_with('-') => {
                    return Err(format!("Unknown option for configure approvals: {other}.").into());
                }
                positional => {
                    if name.is_some() {
                        return Err(format!(
                            "Unexpected positional argument \"{positional}\" for configure approvals."
                        )
                        .into());
                    }
                    name = Some(positional.to_owned());
                }
            }
            i += 1;
        }
        if parsed.yes && parsed.dry_run {
            return Err("Choose one of --yes, --dry-run.".into());
        }
        if parsed.reviewer_instance.is_some() && parsed.reviewer.is_none() {
            return Err("--reviewer-instance requires --reviewer AGENTS.".into());
        }
        let name = name.ok_or("configure approvals requires a delegation NAME.")?;
        validate_name(&name)?;
        Ok((name, parsed))
    }
}

enum ReviewStep {
    Apply(Value),
    Edit,
    Done,
}

async fn preview_and_review(
    root: &Path,
    name: &str,
    approvals: bool,
    proposal: &Value,
    yes_flag: bool,
    dry_run: bool,
    json_output: bool,
) -> Result<ReviewStep, Error> {
    let base = format!(
        "/admin/{}/{}/",
        if approvals {
            "approval-delegations"
        } else {
            "support-grants"
        },
        encoded(name)
    );
    let view = admin(
        root,
        &format!("{base}preview"),
        Method::POST,
        proposal.clone(),
    )
    .await?;

    if dry_run {
        if json_output {
            print_json(&view)?;
        } else {
            decision_preview(&view, approvals)?;
        }
        return Ok(ReviewStep::Done);
    }

    if yes_flag {
        return Ok(ReviewStep::Apply(view));
    }

    decision_preview(&view, approvals)?;
    loop {
        match safeyolo_proxy::cli_spec::choose("configure", "apply", &[], None)?.as_deref() {
            Some("a") => return Ok(ReviewStep::Apply(view)),
            Some("e") => return Ok(ReviewStep::Edit),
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
                return Ok(ReviewStep::Done);
            }
        }
    }
}

async fn submit_apply(
    root: &Path,
    name: &str,
    approvals: bool,
    proposal: &mut Value,
    view: &Value,
    yes_flag: bool,
    json_output: bool,
) -> Result<bool, Error> {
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
            if json_output {
                print_json(&saved)?;
            } else {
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
                    println!(
                        "Audit delivery: {}",
                        format_compact_value(&saved["audit_status"])
                    );
                }
            }
            Ok(true)
        }
        Err(error) => {
            let Some(refusal) = error
                .downcast_ref::<native_client::ApiError>()
                .filter(|e| e.status == 409)
            else {
                if !json_output {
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
                }
                return Err(error);
            };
            if yes_flag {
                let server_msg = refusal.body["error"].as_str().unwrap_or("");
                if !server_msg.is_empty() {
                    return Err(format!("Apply refused for {name}: {server_msg}").into());
                }
                return Err(format!(
                    "Apply refused for {name} (HTTP 409); re-run to inspect current state."
                )
                .into());
            }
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
            proposal["expected_revision"] = revision;
            proposal[field]["acknowledgment"] = Value::Null;
            proposal["authority"]["considered"] = Value::Null;
            if refusal.body.get("after").is_some() {
                show_preview(&refusal.body, approvals)?;
            }
            Ok(!yes(
                label("label_prepare_a_new_preview_for_the_same_requested_identities_and_powers"),
                false,
            )?)
        }
    }
}

fn value_string_list(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn has_factory_directions(grant: &Value) -> bool {
    grant["factory_directions"]
        .as_array()
        .is_some_and(|items| !items.is_empty())
}

fn support_one_line_summary(grant: &Value) -> String {
    if grant.is_null() {
        return "none".into();
    }
    let supporter = text(&grant["support"]["name"]);
    let targets = names(&grant["targets"]).join(", ");
    let scope = if grant["guest_admin"] == true {
        "full VM control"
    } else if grant["lifecycle"]
        .as_array()
        .is_some_and(|items| !items.is_empty())
    {
        "restart & view"
    } else {
        "view only"
    };
    format!("{supporter} -> {targets} ({scope})")
}

fn apply_support_preset(grant: &mut Value, preset: prompt_kit::AccessPreset) {
    match preset {
        prompt_kit::AccessPreset::ViewOnly => {
            grant["guest_admin"] = json!(false);
            grant["guest_logs"] = json!([]);
            grant["lifecycle"] = json!([]);
            grant["notifications"] = json!([]);
            grant["signal_rooms"] = json!([]);
            grant["factory_directions"] = json!([]);
        }
        prompt_kit::AccessPreset::RestartOnly => {
            grant["guest_admin"] = json!(false);
            grant["guest_logs"] = json!([]);
            grant["lifecycle"] = json!(prompt_kit::ALL_LIFECYCLE);
            grant["notifications"] = json!([]);
            grant["signal_rooms"] = json!([]);
            grant["factory_directions"] = json!([]);
        }
        prompt_kit::AccessPreset::FullVmControl => {
            grant["guest_admin"] = json!(true);
            grant["guest_logs"] = json!([]);
            grant["lifecycle"] = json!(prompt_kit::ALL_LIFECYCLE);
            grant["notifications"] = json!([]);
            grant["signal_rooms"] = json!([]);
            grant["factory_directions"] = json!([]);
        }
        prompt_kit::AccessPreset::Custom => {}
    }
}

fn prompt_support_agent(owner: &Identity, grant: &mut Value) -> Result<(), Error> {
    if let Some(remote_id) = grant["support_instance_id"].as_str() {
        println!(
            "Current remote support agent: {} on {}",
            safe(text(&grant["support"]["name"])),
            safe(remote_id)
        );
        if yes("Keep this remote support agent?", true)? {
            return Ok(());
        }
    }
    let default_supporter =
        if grant["support_instance_id"].is_null() && grant["support"]["name"].is_string() {
            vec![text(&grant["support"]["name"]).to_owned()]
        } else {
            Vec::new()
        };
    let (source, selected) = match prompt_kit::pick_agents(
        "Grant support to",
        &owner.agents,
        false,
        true,
        &default_supporter,
    )? {
        prompt_kit::AgentSelection::Agents(mut items) => (None, items.remove(0)),
        prompt_kit::AgentSelection::Remote => {
            let path = PathBuf::from(ask(&human("identity_file", &[]), "")?);
            let remote = load_identity_from_path(&path)?;
            let mut items = match prompt_kit::pick_agents(
                "Remote support agent",
                &remote.agents,
                false,
                false,
                &[],
            )? {
                prompt_kit::AgentSelection::Agents(items) => items,
                prompt_kit::AgentSelection::Remote => unreachable!(),
            };
            (Some(remote), items.remove(0))
        }
    };
    grant["support"] = selected;
    grant
        .as_object_mut()
        .unwrap()
        .shift_remove("support_peer_epoch");
    grant
        .as_object_mut()
        .unwrap()
        .shift_remove("support_instance_id");
    if let Some(remote) = source
        && remote.instance_id != owner.instance_id
    {
        grant["support_instance_id"] = json!(remote.instance_id);
        grant["support"]["name"] = json!(ask(
            label("label_owner_side_display_handle_for_this_remote_support_agent"),
            text(&grant["support"]["name"])
        )?);
    }
    Ok(())
}

fn prompt_support_targets(owner: &Identity, name: &str, grant: &mut Value) -> Result<(), Error> {
    let mut defaults = names(&grant["targets"]);
    if defaults.is_empty() && owner.agents.iter().any(|a| a["name"] == name) {
        defaults.push(name.to_owned());
    }
    let selected =
        match prompt_kit::pick_agents("Applies to", &owner.agents, true, false, &defaults)? {
            prompt_kit::AgentSelection::Agents(items) => items,
            prompt_kit::AgentSelection::Remote => unreachable!(),
        };
    grant["targets"] = json!(selected);
    Ok(())
}

fn prompt_guest_logs(grant: &mut Value) -> Result<(), Error> {
    let current_paths = strings(&grant["guest_logs"]);
    let paths = ask(
        "Exact absolute guest log paths (comma-separated, or none)",
        if current_paths.is_empty() {
            "none"
        } else {
            &current_paths
        },
    )?;
    grant["guest_logs"] = if paths.eq_ignore_ascii_case("none") || paths.trim().is_empty() {
        json!([])
    } else {
        json!(words(&paths))
    };
    Ok(())
}

fn prompt_notices_and_rooms(grant: &mut Value) -> Result<(), Error> {
    let current_notices = value_string_list(&grant["notifications"]);
    let notices = prompt_kit::pick_named_flags(
        "Operational notices",
        &prompt_kit::NOTIFICATION_OPTIONS,
        &current_notices,
    )?;
    grant["notifications"] = json!(notices);
    if grant["notifications"]
        .as_array()
        .is_some_and(|arr| arr.contains(&json!("needs_operator")))
    {
        grant["signal_rooms"] = json!(words(&ask(
            "Signal room names for needs_operator (comma-separated)",
            &strings(&grant["signal_rooms"])
        )?));
    } else {
        grant["signal_rooms"] = json!([]);
    }
    Ok(())
}

fn prompt_custom_support_access(
    root: &Path,
    owner: &Identity,
    grant: &mut Value,
) -> Result<(), Error> {
    let guest_admin = yes(
        "Allow full VM control (arbitrary guest commands, sudo, files, active tokens)?",
        grant["guest_admin"] == true,
    )?;
    grant["guest_admin"] = json!(guest_admin);
    if guest_admin {
        // Guest admin already reaches all guest files; skip the redundant log path prompt.
        grant["guest_logs"] = json!([]);
    } else {
        prompt_guest_logs(grant)?;
    }
    let current_lc = value_string_list(&grant["lifecycle"]);
    grant["lifecycle"] = json!(prompt_kit::pick_named_flags(
        "Lifecycle actions",
        &prompt_kit::LIFECYCLE_OPTIONS,
        &current_lc
    )?);
    prompt_notices_and_rooms(grant)?;
    grant["factory_directions"] = factory_directions(root, owner, grant)?;
    Ok(())
}

fn prompt_remote_routes_edit(root: &Path, explicit_routes: &mut Vec<String>) -> Result<(), Error> {
    let routes = configured_remote_routes(root)?;
    if routes.is_empty() {
        println!("No federated owner routes configured on this instance.");
        return Ok(());
    }
    let options: Vec<(&str, &str)> = routes
        .iter()
        .map(|(name, id)| (name.as_str(), id.as_str()))
        .collect();
    *explicit_routes = prompt_kit::pick_named_flags(
        "Remote hosts to include in composition check",
        &options,
        explicit_routes,
    )?;
    Ok(())
}

fn edit_support_field(
    root: &Path,
    owner: &Identity,
    name: &str,
    grant: &mut Value,
    explicit_routes: &mut Vec<String>,
) -> Result<(), Error> {
    let guest_admin = grant["guest_admin"] == true;
    let has_routes = !configured_remote_routes(root)?.is_empty();
    println!("\nEdit field:");
    println!("  1  Support agent");
    println!("  2  Target agents");
    println!("  3  Access level (preset or custom)");
    println!("  4  Lifecycle actions");
    if !guest_admin {
        println!("  5  Guest log paths");
    }
    println!("  6  Operational notices & signal rooms");
    println!("  7  Expiry");
    if has_routes {
        println!("  8  Remote hosts in composition check");
    }
    println!("  b  Back to review");
    let choice = ask("Field", "b")?;
    match choice.trim().to_ascii_lowercase().as_str() {
        "1" => prompt_support_agent(owner, grant)?,
        "2" => prompt_support_targets(owner, name, grant)?,
        "3" => {
            let default_preset = prompt_kit::infer_preset(
                grant["guest_admin"] == true,
                &value_string_list(&grant["lifecycle"]),
                &value_string_list(&grant["guest_logs"]),
                &value_string_list(&grant["notifications"]),
                has_factory_directions(grant),
            );
            let preset = prompt_kit::pick_access_preset(default_preset)?;
            if preset == prompt_kit::AccessPreset::Custom {
                prompt_custom_support_access(root, owner, grant)?;
            } else {
                apply_support_preset(grant, preset);
            }
        }
        "4" => {
            let current_lc = value_string_list(&grant["lifecycle"]);
            grant["lifecycle"] = json!(prompt_kit::pick_named_flags(
                "Lifecycle actions",
                &prompt_kit::LIFECYCLE_OPTIONS,
                &current_lc
            )?);
        }
        "5" if !guest_admin => prompt_guest_logs(grant)?,
        "6" => prompt_notices_and_rooms(grant)?,
        "7" => {
            grant["expires_at"] =
                prompt_kit::prompt_expiry("Expires", grant["expires_at"].as_str())?;
        }
        "8" if has_routes => prompt_remote_routes_edit(root, explicit_routes)?,
        _ => {}
    }
    Ok(())
}

async fn support(root: &Path, args: &[String]) -> Result<(), Error> {
    let (name, opts) = SupportArgs::parse(args)?;
    let owner = identity(root)?;
    let (mut grant, revision) = current(root, false, &name).await?;
    let existing = !grant.is_null();
    let non_interactive = opts.yes || opts.dry_run;

    if grant.is_null() {
        grant = json!({
            "instance_id": owner.instance_id,
            "guest_admin": false,
            "guest_logs": [],
            "lifecycle": [],
            "notifications": [],
            "signal_rooms": [],
            "expires_at": null,
            "acknowledgment": null
        });
    }

    if !non_interactive && !opts.json {
        println!(
            "Support grant \"{}\" — current: {}",
            safe(&name),
            safe(&support_one_line_summary(&if existing {
                grant.clone()
            } else {
                Value::Null
            }))
        );
    }

    // 1. Support agent (--from / --from-instance or interactive picker)
    if let Some(from_name) = &opts.from {
        let source = match &opts.from_instance {
            Some(path) => load_identity_from_path(path)?,
            None => identity(root)?,
        };
        let selected = resolve_agents_by_spec(&source.agents, from_name, false)?.remove(0);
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
        }
    } else if !existing {
        if non_interactive {
            return Err("Missing --from AGENT for non-interactive configure support.".into());
        }
        prompt_support_agent(&owner, &mut grant)?;
    } else if !non_interactive {
        prompt_support_agent(&owner, &mut grant)?;
    }

    // 2. Target agents (--to or interactive picker)
    if let Some(to_spec) = &opts.to {
        grant["targets"] = json!(resolve_agents_by_spec(&owner.agents, to_spec, true)?);
    } else if !existing {
        if non_interactive {
            return Err("Missing --to AGENTS for non-interactive configure support.".into());
        }
        prompt_support_targets(&owner, &name, &mut grant)?;
    } else if !non_interactive {
        prompt_support_targets(&owner, &name, &mut grant)?;
    }

    // 3. Access level (preset + explicit flag overrides, or interactive preset picker)
    if opts.has_access_override() {
        if opts.preset == Some(prompt_kit::AccessPreset::Custom)
            && !opts.has_explicit_access_flags()
        {
            if non_interactive {
                return Err(
                    "--preset custom requires explicit access flags (--guest-admin, --lifecycle, --guest-logs, or --notices) in non-interactive mode."
                        .into(),
                );
            }
            prompt_custom_support_access(root, &owner, &mut grant)?;
        } else {
            if let Some(preset) = opts.preset {
                apply_support_preset(&mut grant, preset);
            }
            if let Some(ga) = opts.guest_admin {
                grant["guest_admin"] = json!(ga);
                if ga {
                    grant["guest_logs"] = json!([]);
                }
            }
            if let Some(logs) = &opts.guest_logs {
                if grant["guest_admin"] == true && !logs.eq_ignore_ascii_case("none") {
                    return Err(
                        "--guest-logs is unnecessary when --guest-admin is enabled (guest admin already reaches all guest files)."
                            .into(),
                    );
                }
                grant["guest_logs"] = if logs.eq_ignore_ascii_case("none") {
                    json!([])
                } else {
                    json!(words(logs))
                };
            }
            if let Some(lc) = &opts.lifecycle {
                let selected =
                    prompt_kit::parse_flag_selection(lc, &prompt_kit::LIFECYCLE_OPTIONS, &[])
                        .map_err(Error::from)?
                        .ok_or("Invalid --lifecycle value.")?;
                grant["lifecycle"] = json!(selected);
            }
            if let Some(notices) = &opts.notices {
                let selected = prompt_kit::parse_flag_selection(
                    notices,
                    &prompt_kit::NOTIFICATION_OPTIONS,
                    &[],
                )
                .map_err(Error::from)?
                .ok_or("Invalid --notices value.")?;
                grant["notifications"] = json!(selected);
            }
            let has_needs_operator = grant["notifications"]
                .as_array()
                .is_some_and(|arr| arr.contains(&json!("needs_operator")));
            if let Some(rooms) = &opts.signal_rooms {
                if !has_needs_operator {
                    return Err(
                        "--signal-rooms requires --notices to include needs_operator.".into(),
                    );
                }
                grant["signal_rooms"] = json!(words(rooms));
            } else if has_needs_operator {
                let existing_rooms = value_string_list(&grant["signal_rooms"]);
                if existing_rooms.is_empty() {
                    if non_interactive {
                        return Err(
                            "--notices needs_operator requires --signal-rooms ROOMS.".into()
                        );
                    }
                    grant["signal_rooms"] = json!(words(&ask(
                        "Signal room names for needs_operator (comma-separated)",
                        ""
                    )?));
                }
            } else {
                grant["signal_rooms"] = json!([]);
            }
        }
    } else if !non_interactive {
        let default_preset = if existing {
            prompt_kit::infer_preset(
                grant["guest_admin"] == true,
                &value_string_list(&grant["lifecycle"]),
                &value_string_list(&grant["guest_logs"]),
                &value_string_list(&grant["notifications"]),
                has_factory_directions(&grant),
            )
        } else {
            prompt_kit::AccessPreset::ViewOnly
        };
        let preset = prompt_kit::pick_access_preset(default_preset)?;
        if preset == prompt_kit::AccessPreset::Custom {
            prompt_custom_support_access(root, &owner, &mut grant)?;
        } else {
            apply_support_preset(&mut grant, preset);
        }
    }

    // 4. Expiry (--expires or interactive prompt)
    if let Some(exp) = &opts.expires {
        let parsed = prompt_kit::parse_expiry(exp).map_err(Error::from)?;
        grant["expires_at"] = parsed.map_or(Value::Null, Value::String);
    } else if !non_interactive {
        grant["expires_at"] = prompt_kit::prompt_expiry("Expires", grant["expires_at"].as_str())?;
    }

    let mut explicit_routes = opts.include_remote.clone();
    let mut expected_revision = revision;
    loop {
        grant["acknowledgment"] = Value::Null;
        let referenced: Vec<&str> = grant["support_instance_id"].as_str().into_iter().collect();
        let authority = resolve_authority_owners(root, &owner, &referenced, &explicit_routes)?;
        let mut proposal = json!({
            "expected_revision": expected_revision,
            "grant": grant,
            "authority": authority
        });
        match preview_and_review(
            root,
            &name,
            false,
            &proposal,
            opts.yes,
            opts.dry_run,
            opts.json,
        )
        .await?
        {
            ReviewStep::Done => return Ok(()),
            ReviewStep::Edit => {
                edit_support_field(root, &owner, &name, &mut grant, &mut explicit_routes)?;
            }
            ReviewStep::Apply(view) => {
                if submit_apply(
                    root,
                    &name,
                    false,
                    &mut proposal,
                    &view,
                    opts.yes,
                    opts.json,
                )
                .await?
                {
                    return Ok(());
                }
                expected_revision = proposal["expected_revision"].clone();
            }
        }
    }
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
            "Factory {} -> operator-input agent {}",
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
        let current_types = value_string_list(&old["types"]);
        let types = json!(prompt_kit::pick_named_flags(
            "Approved direction types",
            &choices,
            &current_types
        )?);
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

fn prompt_delegation_reviewers(owner: &Identity, delegation: &mut Value) -> Result<(), Error> {
    let has_remote = delegation["reviewers"]
        .as_array()
        .is_some_and(|items| items.iter().any(|r| r["instance_id"].is_string()));
    if has_remote {
        let desc: Vec<String> = delegation["reviewers"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| {
                if let Some(inst) = r["instance_id"].as_str() {
                    format!("{} on {}", safe(text(&r["name"])), safe(inst))
                } else {
                    safe(text(&r["name"]))
                }
            })
            .collect();
        println!("Current reviewers: {}", desc.join(", "));
        if yes("Keep these remote reviewers?", true)? {
            return Ok(());
        }
    }
    let defaults = if has_remote {
        Vec::new()
    } else {
        names(&delegation["reviewers"])
    };
    let (source, mut reviewers) = match prompt_kit::pick_agents(
        "Reviewers (each can decide alone)",
        &owner.agents,
        true,
        true,
        &defaults,
    )? {
        prompt_kit::AgentSelection::Agents(items) => (None, items),
        prompt_kit::AgentSelection::Remote => {
            let path = PathBuf::from(ask(&human("identity_file", &[]), "")?);
            let remote = load_identity_from_path(&path)?;
            let items = match prompt_kit::pick_agents(
                "Remote reviewers (each can decide alone)",
                &remote.agents,
                true,
                false,
                &[],
            )? {
                prompt_kit::AgentSelection::Agents(items) => items,
                prompt_kit::AgentSelection::Remote => unreachable!(),
            };
            (Some(remote), items)
        }
    };
    if let Some(remote) = source
        && remote.instance_id != owner.instance_id
    {
        for reviewer in &mut reviewers {
            reviewer["instance_id"] = json!(remote.instance_id);
            reviewer["name"] = json!(ask(
                label("label_local_display_name"),
                text(&reviewer["name"])
            )?);
        }
    }
    delegation["reviewers"] = json!(reviewers);
    Ok(())
}

fn prompt_delegation_beneficiaries(owner: &Identity, delegation: &mut Value) -> Result<(), Error> {
    let defaults = names(&delegation["beneficiaries"]);
    let beneficiaries =
        match prompt_kit::pick_agents("Beneficiaries", &owner.agents, true, false, &defaults)? {
            prompt_kit::AgentSelection::Agents(items) => items,
            prompt_kit::AgentSelection::Remote => unreachable!(),
        };
    delegation["beneficiaries"] = json!(beneficiaries);
    Ok(())
}

fn parse_grant_seconds(input: &str) -> Result<Value, Error> {
    let trimmed = input.trim();
    if trimmed.eq_ignore_ascii_case("run") {
        return Ok(Value::Null);
    }
    let seconds = trimmed
        .parse::<u64>()
        .map_err(|_| "Issued-permission lifetime must be \"run\" or positive seconds.")?;
    if seconds == 0 {
        return Err("Issued-permission lifetime must be \"run\" or positive seconds.".into());
    }
    Ok(json!(seconds))
}

fn prompt_grant_seconds(delegation: &mut Value) -> Result<(), Error> {
    let default = delegation["grant_seconds"]
        .as_u64()
        .map_or_else(|| "run".into(), |v| v.to_string());
    let answer = ask(label("label_issued_permission_lifetime"), &default)?;
    delegation["grant_seconds"] = parse_grant_seconds(&answer)?;
    Ok(())
}

async fn prompt_delegation_scopes(
    root: &Path,
    name: &str,
    delegation: &mut Value,
) -> Result<(), Error> {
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
    Ok(())
}

async fn edit_approvals_field(
    root: &Path,
    owner: &Identity,
    name: &str,
    delegation: &mut Value,
    explicit_routes: &mut Vec<String>,
) -> Result<(), Error> {
    let has_gateway = delegation["scopes"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|s| s["type"] == "gateway_route");
    let has_routes = !configured_remote_routes(root)?.is_empty();
    println!("\nEdit field:");
    println!("  1  Reviewers");
    println!("  2  Beneficiaries");
    println!("  3  Approval scopes");
    println!("  4  Delegation expiry");
    println!("  5  Issued-permission lifetime");
    if has_gateway {
        println!("  6  Gateway decisions (once vs remembered)");
    }
    if has_routes {
        println!("  7  Remote hosts in composition check");
    }
    println!("  b  Back to review");
    let choice = ask("Field", "b")?;
    match choice.trim().to_ascii_lowercase().as_str() {
        "1" => prompt_delegation_reviewers(owner, delegation)?,
        "2" => prompt_delegation_beneficiaries(owner, delegation)?,
        "3" => prompt_delegation_scopes(root, name, delegation).await?,
        "4" => {
            delegation["expires_at"] =
                prompt_kit::prompt_expiry("Delegation expires", delegation["expires_at"].as_str())?;
        }
        "5" => prompt_grant_seconds(delegation)?,
        "6" if has_gateway => {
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
        "7" if has_routes => prompt_remote_routes_edit(root, explicit_routes)?,
        _ => {}
    }
    Ok(())
}

async fn approvals(root: &Path, args: &[String]) -> Result<(), Error> {
    let (name, opts) = ApprovalsArgs::parse(args)?;
    let owner = identity(root)?;
    let (mut delegation, revision) = current(root, true, &name).await?;
    let existing = !delegation.is_null();
    let non_interactive = opts.yes || opts.dry_run;

    if delegation.is_null() {
        delegation = json!({
            "scopes": [],
            "expires_at": null,
            "grant_seconds": null,
            "gateway_once": true,
            "acknowledgment": null
        });
    }

    if !non_interactive && !opts.json {
        println!(
            "{}",
            human(
                "current_approval",
                &[
                    ("name", &name),
                    (
                        "current",
                        &if !existing {
                            human("none", &[])
                        } else {
                            delegation_summary(&delegation)
                        }
                    )
                ]
            )
        );
    }

    // 1. Reviewers
    if let Some(reviewer_spec) = &opts.reviewer {
        let source = match &opts.reviewer_instance {
            Some(path) => load_identity_from_path(path)?,
            None => identity(root)?,
        };
        let mut reviewers = resolve_agents_by_spec(&source.agents, reviewer_spec, true)?;
        if source.instance_id != owner.instance_id {
            for reviewer in &mut reviewers {
                reviewer["instance_id"] = json!(source.instance_id);
            }
        }
        delegation["reviewers"] = json!(reviewers);
    } else if !existing {
        if non_interactive {
            return Err(
                "Missing --reviewer AGENTS for non-interactive configure approvals.".into(),
            );
        }
        prompt_delegation_reviewers(&owner, &mut delegation)?;
    } else if !non_interactive {
        prompt_delegation_reviewers(&owner, &mut delegation)?;
    }

    // 2. Beneficiaries
    if let Some(ben_spec) = &opts.beneficiary {
        delegation["beneficiaries"] = json!(resolve_agents_by_spec(&owner.agents, ben_spec, true)?);
    } else if !existing {
        if non_interactive {
            return Err(
                "Missing --beneficiary AGENTS for non-interactive configure approvals.".into(),
            );
        }
        prompt_delegation_beneficiaries(&owner, &mut delegation)?;
    } else if !non_interactive {
        prompt_delegation_beneficiaries(&owner, &mut delegation)?;
    }

    // 3. Scopes
    if !opts.scope_network.is_empty() {
        let scopes: Vec<Value> = opts
            .scope_network
            .iter()
            .map(|spec| parse_network_scope_spec(spec))
            .collect::<Result<_, _>>()?;
        delegation["scopes"] = json!(scopes);
        delegation
            .as_object_mut()
            .unwrap()
            .shift_remove("definition_revisions");
    } else if non_interactive {
        if delegation["scopes"].as_array().is_none_or(Vec::is_empty) {
            return Err(
                "Missing --scope-network SPEC for non-interactive configure approvals.".into(),
            );
        }
    } else if delegation["scopes"]
        .as_array()
        .is_some_and(|v| !v.is_empty())
        && yes(label("label_keep_these_scopes"), true)?
    {
        // Preserve complete prepared scopes, including definition bindings.
    } else {
        prompt_delegation_scopes(root, &name, &mut delegation).await?;
    }

    // 4. Delegation expiry
    if let Some(exp) = &opts.expires {
        let parsed = prompt_kit::parse_expiry(exp).map_err(Error::from)?;
        delegation["expires_at"] = parsed.map_or(Value::Null, Value::String);
    } else if !non_interactive {
        delegation["expires_at"] =
            prompt_kit::prompt_expiry("Delegation expires", delegation["expires_at"].as_str())?;
    }

    // 5. Issued-permission lifetime
    if let Some(gs) = &opts.grant_seconds {
        delegation["grant_seconds"] = parse_grant_seconds(gs)?;
    } else if !non_interactive {
        prompt_grant_seconds(&mut delegation)?;
    }

    // 6. Gateway decision retention
    if let Some(once) = opts.gateway_once {
        delegation["gateway_once"] = json!(once);
    } else if !non_interactive
        && delegation["scopes"]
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

    let mut explicit_routes = opts.include_remote.clone();
    let mut expected_revision = revision;
    loop {
        delegation["acknowledgment"] = Value::Null;
        let referenced: Vec<&str> = delegation["reviewers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r["instance_id"].as_str())
            .collect();
        let authority = resolve_authority_owners(root, &owner, &referenced, &explicit_routes)?;
        let mut proposal = json!({
            "expected_revision": expected_revision,
            "delegation": delegation,
            "authority": authority
        });
        match preview_and_review(
            root,
            &name,
            true,
            &proposal,
            opts.yes,
            opts.dry_run,
            opts.json,
        )
        .await?
        {
            ReviewStep::Done => return Ok(()),
            ReviewStep::Edit => {
                edit_approvals_field(root, &owner, &name, &mut delegation, &mut explicit_routes)
                    .await?;
            }
            ReviewStep::Apply(view) => {
                if submit_apply(root, &name, true, &mut proposal, &view, opts.yes, opts.json)
                    .await?
                {
                    return Ok(());
                }
                expected_revision = proposal["expected_revision"].clone();
            }
        }
    }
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
            format_compact_value(&entry["summary"])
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
            let owner = identity(root)?;
            let referenced: Vec<&str> = saved["support_instance_id"].as_str().into_iter().collect();
            let owners = resolve_authority_owners(root, &owner, &referenced, &[])?;
            let report = admin(
                root,
                &format!("/admin/support-grants/{}/report", encoded(name)),
                Method::POST,
                json!({"owners": owners["owners"], "remove": true}),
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
        ["connection", ..] => connection::run(root, &arguments[1..]).await,
        ["support", ..] => support(root, &arguments[1..]).await,
        ["approvals", ..] => approvals(root, &arguments[1..]).await,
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
            let name = match operation {
                "support" => SupportArgs::parse(&args[1..])
                    .map(|(n, _)| n)
                    .unwrap_or_default(),
                "approvals" => ApprovalsArgs::parse(&args[1..])
                    .map(|(n, _)| n)
                    .unwrap_or_default(),
                _ => args.get(1).cloned().unwrap_or_default(),
            };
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
                        ("name", &name)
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
    fn support_args_parse_flags_and_reject_conflicts() {
        let args: Vec<String> = [
            "dron",
            "--from",
            "codey",
            "--to=dron,laya",
            "--preset",
            "full",
            "--expires",
            "7d",
            "--include-remote",
            "prod-mac",
            "--include-remote",
            "ci-linux",
            "--dry-run",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let (name, parsed) = SupportArgs::parse(&args).unwrap();
        assert_eq!(name, "dron");
        assert_eq!(parsed.from.as_deref(), Some("codey"));
        assert_eq!(parsed.to.as_deref(), Some("dron,laya"));
        assert_eq!(parsed.preset, Some(prompt_kit::AccessPreset::FullVmControl));
        assert_eq!(parsed.expires.as_deref(), Some("7d"));
        assert_eq!(parsed.include_remote, vec!["prod-mac", "ci-linux"]);
        assert!(parsed.dry_run);
        assert!(!parsed.yes);

        let conflict: Vec<String> = ["dron", "--yes", "--dry-run"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert!(SupportArgs::parse(&conflict).is_err());

        let ga_conflict: Vec<String> = ["dron", "--guest-admin", "--no-guest-admin"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert!(SupportArgs::parse(&ga_conflict).is_err());

        let orphan_inst: Vec<String> = ["dron", "--from-instance", "/tmp/remote"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert!(SupportArgs::parse(&orphan_inst).is_err());
    }

    #[test]
    fn approvals_args_and_network_scope_spec_parse() {
        let args: Vec<String> = [
            "builds",
            "--reviewer",
            "laya",
            "--beneficiary",
            "dron",
            "--scope-network",
            "api.example.com:443,8443/request",
            "--scope-network",
            "registry.example.com:all",
            "--grant-seconds",
            "3600",
            "--yes",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let (name, parsed) = ApprovalsArgs::parse(&args).unwrap();
        assert_eq!(name, "builds");
        assert_eq!(parsed.reviewer.as_deref(), Some("laya"));
        assert_eq!(parsed.beneficiary.as_deref(), Some("dron"));
        assert_eq!(parsed.scope_network.len(), 2);
        assert!(parsed.yes);

        let scope1 = parse_network_scope_spec(&parsed.scope_network[0]).unwrap();
        assert_eq!(scope1["host"], "api.example.com");
        assert_eq!(scope1["ports"], json!([443, 8443]));
        assert_eq!(scope1["all_ports"], false);
        assert_eq!(scope1["actions"], json!(["request"]));

        let scope2 = parse_network_scope_spec(&parsed.scope_network[1]).unwrap();
        assert_eq!(scope2["host"], "registry.example.com");
        assert_eq!(scope2["all_ports"], true);
        assert_eq!(scope2["actions"], json!(["request", "connect"]));

        let scope_v6 = parse_network_scope_spec("[::1]:443/request").unwrap();
        assert_eq!(scope_v6["host"], "::1");
        assert_eq!(scope_v6["ports"], json!([443]));
        assert_eq!(scope_v6["actions"], json!(["request"]));

        let orphan_rev: Vec<String> = ["builds", "--reviewer-instance", "/tmp/remote"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert!(ApprovalsArgs::parse(&orphan_rev).is_err());

        assert!(parse_network_scope_spec("api.example.com:notaport").is_err());
        assert!(parse_network_scope_spec("api.example.com:443/invalid").is_err());
    }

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
