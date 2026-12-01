//! First-use choices edit the ordinary policy, lists and scanner configuration.

use crate::{Error, cli_spec, host_platform, native_client::admin, policy::Policy};
use hyper::Method;
use serde_json::{Value, json};
use std::{fs, io::IsTerminal, path::Path, time::Duration};
use toml_edit::{Array, DocumentMut, Item, Table, value};
use zeroize::Zeroizing;

const FAMILY: &str = "policy_setup";
const THREATS: &str = "first_use_threats";
const PACKAGES: &str = "first_use_packages";
const PACKAGE_FILE: &str = "lists/first-use-packages-20261201.txt";
const PACKAGE_HOSTS: &str = include_str!("../config/first-use-packages.txt");

#[derive(Default)]
struct Choices {
    network: Option<String>,
    content: Option<String>,
    feed: Option<String>,
    patterns: Option<String>,
    apply: bool,
    preview: bool,
}

impl Choices {
    fn parse(args: &[String]) -> Result<Self, Error> {
        let mut choices = Self::default();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--network" | "--content" | "--feed" | "--patterns" => {
                    let input = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
                    let field = match arg.as_str() {
                        "--network" => &mut choices.network,
                        "--content" => &mut choices.content,
                        "--feed" => &mut choices.feed,
                        _ => &mut choices.patterns,
                    };
                    if field.replace(input.clone()).is_some() {
                        return Err(format!("{arg} was supplied twice").into());
                    }
                }
                "--apply" => choices.apply = true,
                "--preview" => choices.preview = true,
                _ => return Err(cli_spec::UsageError(message("usage")).into()),
            }
        }
        if choices.apply && choices.preview {
            return Err(cli_spec::UsageError(message("usage")).into());
        }
        Ok(choices)
    }
}

fn message(state: &str) -> String {
    cli_spec::template(FAMILY, state, &[])
}

fn table<'a>(
    document: &'a mut DocumentMut,
    name: &str,
) -> Result<&'a mut dyn toml_edit::TableLike, Error> {
    if !document.contains_key(name) {
        document[name] = Item::Table(Table::new());
    }
    document[name]
        .as_table_like_mut()
        .ok_or_else(|| format!("{name} must be a table").into())
}

/// A custom policy (including a deliberately supplied policy) is already a
/// choice. Do not infer missing decisions from a wildcard in adopted policy.
pub(crate) fn fresh(config: &Path) -> Result<bool, Error> {
    let selected = crate::native_config::read(config)?;
    let path = selected.policy_file.ok_or("policy file is unavailable")?;
    Ok(fs::read_to_string(path)? == include_str!("../config/native/policy.toml"))
}

fn remove_choice(document: &mut DocumentMut, name: &str) -> Result<(), Error> {
    let hosts = table(document, "hosts")?;
    if let Some(rule) = hosts.get(&format!("${name}")) {
        if !rule.as_table_like().is_some_and(|rule| {
            rule.len() == 1
                && matches!(
                    rule.get("egress").and_then(Item::as_str),
                    Some("allow" | "deny")
                )
        }) {
            return Err(message("custom_collision").into());
        }
        hosts.remove(&format!("${name}"));
    }
    // Keep source definitions and local list files. Other rules can use them.
    Ok(())
}

fn host_choice(document: &mut DocumentMut, host: &str, action: &str) -> Result<(), Error> {
    let hosts = table(document, "hosts")?;
    if !hosts.contains_key(host) {
        hosts.insert(host, Item::Table(Table::new()));
    }
    hosts.get_mut(host).unwrap()["egress"] = value(action);
    Ok(())
}

fn custom_patterns(path: &Path) -> Result<toml_edit::ArrayOfTables, Error> {
    let source = Zeroizing::new(fs::read_to_string(path)?);
    let mut fragment: DocumentMut = source.parse()?;
    if fragment
        .iter()
        .any(|(key, _)| !matches!(key, "keywords" | "scan_patterns"))
    {
        return Err(message("pattern_file").into());
    }
    let mut patterns = match fragment.remove("scan_patterns") {
        None => toml_edit::ArrayOfTables::new(),
        Some(Item::ArrayOfTables(patterns)) => patterns,
        _ => return Err(message("pattern_file").into()),
    };
    if let Some(keywords) = fragment.get("keywords") {
        for keyword in keywords.as_array().ok_or_else(|| message("pattern_file"))? {
            let keyword = keyword
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| message("pattern_file"))?;
            let digest = crate::jobs::hex(
                ring::digest::digest(&ring::digest::SHA256, keyword.as_bytes()).as_ref(),
            );
            let mut rule = Table::new();
            rule["name"] = value(format!("keyword-{}", &digest[..12]));
            rule["pattern"] = value(regex::escape(keyword));
            rule["target"] = value("both");
            rule["scope"] = value(Array::from_iter(["body"]));
            rule["action"] = value("block");
            patterns.push(rule);
        }
    }
    if patterns.is_empty() {
        return Err(message("pattern_file").into());
    }
    let mut document = DocumentMut::new();
    document["scan_patterns"] = Item::ArrayOfTables(patterns.clone());
    let sensor = crate::policy::parse_toml_document(&document.to_string())?;
    let report = crate::inspection::Scanner::default().load_policy_config(&sensor)?;
    if !report.skipped.is_empty() || report.rules_total != patterns.len() {
        return Err(message("pattern_invalid").into());
    }
    Ok(patterns)
}

fn candidate(saved: &str, choices: &Choices) -> Result<String, Error> {
    let (mut document, integers) = crate::policy::parse_toml_for_edit(saved)?;
    match choices.network.as_deref() {
        Some("recommended" | "allowlist" | "unrestricted") => {
            remove_choice(&mut document, THREATS)?;
            remove_choice(&mut document, PACKAGES)?;
            host_choice(
                &mut document,
                "*",
                if choices.network.as_deref() == Some("allowlist") {
                    "deny"
                } else {
                    "allow"
                },
            )?;
            if choices.network.as_deref() == Some("recommended") {
                let mut reference = toml_edit::InlineTable::new();
                reference.insert("feed", choices.feed.as_deref().unwrap_or("hagezi").into());
                table(&mut document, "lists")?.insert(THREATS, value(reference));
                host_choice(&mut document, &format!("${THREATS}"), "deny")?;
            } else if choices.network.as_deref() == Some("allowlist") {
                table(&mut document, "lists")?.insert(PACKAGES, value(PACKAGE_FILE));
                host_choice(&mut document, &format!("${PACKAGES}"), "allow")?;
                // Exact credential-only host entries supersede list entries.
                // Supply their missing network choice; retain explicit denials.
                let hosts = table(&mut document, "hosts")?;
                for host in PACKAGE_HOSTS
                    .lines()
                    .filter(|line| !line.is_empty() && !line.starts_with('#'))
                {
                    if let Some(rule) = hosts.get_mut(host)
                        && rule.get("egress").is_none()
                    {
                        rule["egress"] = value("allow");
                    }
                }
            }
        }
        Some("keep") => {}
        _ => return Err(cli_spec::UsageError(message("network_invalid")).into()),
    }
    match choices.content.as_deref() {
        Some("none" | "secrets" | "secrets-pii" | "custom") => {
            let controls = table(&mut document, "controls")?;
            if !controls.contains_key("patterns") {
                controls.insert("patterns", Item::Table(Table::new()));
            }
            let patterns = controls.get_mut("patterns").unwrap();
            let mut sets = patterns
                .get("builtin_sets")
                .and_then(Item::as_array)
                .cloned()
                .unwrap_or_default();
            sets.retain(|set| !matches!(set.as_str(), Some("secrets" | "pii")));
            if matches!(choices.content.as_deref(), Some("secrets" | "secrets-pii")) {
                sets.push("secrets");
            }
            if choices.content.as_deref() == Some("secrets-pii") {
                sets.push("pii");
            }
            patterns["builtin_sets"] = value(sets);
            if choices.content.as_deref() != Some("none") {
                patterns["enabled"] = value(true);
                for direction in [
                    "request",
                    "response",
                    "websocket_request",
                    "websocket_response",
                ] {
                    patterns[direction] = value("block");
                }
            }
            if choices.content.as_deref() == Some("custom") {
                let custom = custom_patterns(Path::new(
                    choices
                        .patterns
                        .as_deref()
                        .ok_or_else(|| message("pattern_file"))?,
                ))?;
                if !document.contains_key("scan_patterns") {
                    document["scan_patterns"] =
                        Item::ArrayOfTables(toml_edit::ArrayOfTables::new());
                }
                let existing = document["scan_patterns"]
                    .as_array_of_tables_mut()
                    .ok_or_else(|| message("pattern_file"))?;
                for rule in custom {
                    let name = rule
                        .get("name")
                        .and_then(Item::as_str)
                        .ok_or_else(|| message("pattern_file"))?;
                    if let Some(current) = existing
                        .iter()
                        .find(|r| r.get("name").and_then(Item::as_str) == Some(name))
                    {
                        if crate::policy::parse_toml_document(&current.to_string())?
                            != crate::policy::parse_toml_document(&rule.to_string())?
                        {
                            return Err(message("pattern_collision").into());
                        }
                    } else {
                        existing.push(rule);
                    }
                }
            }
        }
        Some("keep") => {}
        _ => return Err(cli_spec::UsageError(message("content_invalid")).into()),
    }
    Ok(crate::policy::restore_large_toml_integers(
        &document.to_string(),
        &integers,
    ))
}

fn package_list(root: &Path) -> Result<(), Error> {
    let path = root.join(PACKAGE_FILE);
    if path.try_exists()? {
        if fs::read_to_string(path)? != PACKAGE_HOSTS {
            return Err(message("custom_collision").into());
        }
        return Ok(());
    }
    fs::create_dir_all(path.parent().unwrap())?;
    use std::io::Write;
    let mut file = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    file.write_all(PACKAGE_HOSTS.as_bytes())?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)?;
    Ok(())
}

fn review(config: &Path, saved: &str, changed: &str, choices: &Choices) -> Result<Value, Error> {
    let current = crate::policy::parse_toml_document(saved)?;
    let proposed = crate::policy::parse_toml_document(changed)?;
    Ok(
        json!({"instance":config.parent(), "scope":"instance-wide defaults; existing host and agent rules keep their precedence",
        "network":choices.network,"content":choices.content,"feed":choices.feed,
        "current":{"default_egress":current["hosts"]["*"]["egress"],"builtin_sets":current["controls"]["patterns"]["builtin_sets"]},
        "proposed":proposed, "activation":"preview only", "dns":"unchanged; protective DNS is not configured by this command"}),
    )
}

fn show_review(
    config: &Path,
    changed: &str,
    choices: &Choices,
    source: &Value,
) -> Result<(), Error> {
    let document = crate::policy::parse_toml_document(changed)?;
    let wildcard = &document["hosts"]["*"];
    let controls: crate::policy::native::Controls = serde_json::from_value(
        document
            .get("controls")
            .cloned()
            .unwrap_or_else(|| json!({})),
    )?;
    println!(
        "{}",
        cli_spec::template(
            FAMILY,
            "review",
            &[
                (
                    "root",
                    &crate::operator_output::path(config.parent().unwrap_or(Path::new(".")))
                ),
                (
                    "network_choice",
                    &message(&format!("network_{}", choices.network.as_deref().unwrap()))
                ),
                (
                    "content_choice",
                    &message(&format!("content_{}", choices.content.as_deref().unwrap()))
                ),
                (
                    "feed_name",
                    &choices
                        .feed
                        .clone()
                        .unwrap_or_else(|| message("source_none"))
                ),
                (
                    "budget_value",
                    &crate::operator_output::text(&document["budget"])
                ),
                (
                    "rate_value",
                    &crate::operator_output::text(&wildcard["rate"])
                ),
                (
                    "credential_choice",
                    &crate::operator_output::text(&wildcard["unknown_creds"])
                ),
                (
                    "existing_rule_count",
                    &document["agents"]
                        .as_object()
                        .map_or(0, |v| v.len())
                        .to_string()
                ),
            ]
        )
    );
    if choices.content.as_deref() == Some("custom") {
        println!("{}", message("custom_review"));
        for rule in document["scan_patterns"].as_array().into_iter().flatten() {
            println!("{}", crate::operator_output::text(rule));
        }
    }
    println!(
        "{}",
        cli_spec::template(
            FAMILY,
            "control_state",
            &[
                (
                    "credential_enabled",
                    if controls.credentials.enabled {
                        "enabled"
                    } else {
                        "disabled"
                    }
                ),
                (
                    "credential_action",
                    &crate::operator_output::text(&serde_json::to_value(
                        controls.credentials.action
                    )?)
                ),
                (
                    "effective_sets",
                    &crate::operator_output::text(&json!(controls.patterns.builtin_sets))
                ),
                (
                    "custom_pattern_count",
                    &document["scan_patterns"]
                        .as_array()
                        .map_or(0, |rules| rules.len())
                        .to_string()
                ),
            ]
        )
    );
    if source.is_object() {
        println!(
            "{}",
            cli_spec::template(
                FAMILY,
                "source_state",
                &[
                    (
                        "source_kind",
                        &message(&format!("source_{}", source["kind"].as_str().unwrap()))
                    ),
                    (
                        "source_scope",
                        &message(&format!("scope_{}", source["scope"].as_str().unwrap()))
                    ),
                    (
                        "source_age",
                        &crate::operator_output::text(&source["max_age_seconds"])
                    ),
                    (
                        "source_stale",
                        &message(&format!("stale_{}", source["on_stale"].as_str().unwrap()))
                    ),
                    (
                        "source_freshness",
                        &message(if !source["retained"]["snapshot"].is_object() {
                            "source_missing"
                        } else if source["retained"]["stale"] == false {
                            "source_current"
                        } else if source["retained"]["stale"] == true {
                            "source_expired"
                        } else {
                            "source_unknown"
                        })
                    ),
                ]
            )
        );
    }
    Ok(())
}

async fn run_inner(config: &Path, args: &[String]) -> Result<bool, Error> {
    let mut choices = Choices::parse(args)?;
    let terminal = std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && !crate::operator_output::json_requested();
    if !terminal
        && (choices.network.is_none()
            || choices.content.is_none()
            || !(choices.apply || choices.preview))
    {
        return Err(cli_spec::UsageError(message("nonterminal")).into());
    }
    let selected = crate::native_config::read(config)?;
    let path = selected.policy_file.ok_or("policy file is unavailable")?;
    let root = path.parent().ok_or("policy directory is unavailable")?;
    let saved = Zeroizing::new(fs::read_to_string(&path)?);
    if terminal {
        let current = crate::policy::parse_toml_document(&saved)?;
        println!(
            "{}",
            cli_spec::template(
                FAMILY,
                "current",
                &[
                    (
                        "root",
                        &crate::operator_output::path(config.parent().unwrap())
                    ),
                    (
                        "current_egress",
                        &crate::operator_output::text(&current["hosts"]["*"]["egress"])
                    ),
                    (
                        "current_sets",
                        &crate::operator_output::text(
                            current
                                .pointer("/controls/patterns/builtin_sets")
                                .unwrap_or(&json!([]))
                        )
                    ),
                    (
                        "current_source",
                        &if current["lists"][THREATS].is_null() {
                            message("source_none")
                        } else {
                            crate::operator_output::text(&current["lists"][THREATS])
                        }
                    )
                ]
            )
        );
    }
    if choices.network.is_none() {
        println!("{}", message("network"));
        choices.network = match cli_spec::choose(FAMILY, "network", &[], None)?.as_deref() {
            Some("1") => Some("recommended".into()),
            Some("2") => Some("allowlist".into()),
            Some("3") => Some("unrestricted".into()),
            Some("k") => Some("keep".into()),
            _ => return Ok(false),
        };
    }
    if choices.network.as_deref() == Some("keep")
        && saved.as_str() == include_str!("../config/native/policy.toml")
    {
        return Err(message("fresh_choice").into());
    }
    if choices.feed.is_some() && choices.network.as_deref() != Some("recommended") {
        return Err(cli_spec::UsageError(message("feed_option")).into());
    }
    if choices.network.as_deref() == Some("recommended") && choices.feed.is_none() {
        choices.feed = Some("hagezi".into());
    }
    if choices.network.as_deref() == Some("keep") {
        choices.feed = crate::policy::parse_toml_document(&saved)?["lists"][THREATS]["feed"]
            .as_str()
            .map(str::to_owned);
    }
    if choices.content.is_none() {
        println!("{}", message("content"));
        choices.content = match cli_spec::choose(FAMILY, "content", &[], None)?.as_deref() {
            Some("1") => Some("none".into()),
            Some("2") => Some("secrets".into()),
            Some("3") => Some("secrets-pii".into()),
            Some("4") => Some("custom".into()),
            Some("k") => Some("keep".into()),
            _ => return Ok(false),
        };
    }
    if choices.content.as_deref() == Some("custom") && choices.patterns.is_none() && terminal {
        choices.patterns = crate::terminal_input::prompt(&message("pattern_prompt"))?;
        if choices
            .patterns
            .as_deref()
            .is_none_or(|s| s.eq_ignore_ascii_case("q"))
        {
            return Ok(false);
        }
    }
    if choices.patterns.is_some() && choices.content.as_deref() != Some("custom") {
        return Err(cli_spec::UsageError(message("patterns_option")).into());
    }
    let source = if matches!(choices.network.as_deref(), Some("recommended" | "keep"))
        && choices.feed.is_some()
    {
        crate::policy_feeds::first_use_source(root, choices.feed.as_deref().unwrap())?
    } else {
        Value::Null
    };
    let changed = Zeroizing::new(candidate(&saved, &choices)?);
    if terminal {
        show_review(config, &changed, &choices, &source)?;
    }
    if !choices.apply && !choices.preview {
        loop {
            match cli_spec::choose(FAMILY, "apply", &[], None)?.as_deref() {
                Some("a") => {
                    choices.apply = true;
                    break;
                }
                Some("d") => {
                    println!(
                        "{}",
                        crate::network_guard::sanitize_with_limit(&changed, usize::MAX)
                    );
                    if choices.network.as_deref() == Some("allowlist") {
                        println!("{PACKAGE_HOSTS}");
                    }
                }
                Some("p") => {
                    choices.preview = true;
                    break;
                }
                _ => return Ok(false),
            }
        }
    }
    let mut result = review(config, &saved, &changed, &choices)?;
    result["selected_source"] = source;
    if choices.preview {
        if crate::operator_output::json_requested() {
            crate::operator_output::json(&result)?;
        }
        return Ok(false);
    }
    if choices.network.as_deref() == Some("recommended") {
        let status = crate::policy_feeds::prepare_first_use(
            root,
            choices.feed.as_deref().unwrap(),
            result["selected_source"]["configuration_digest"]
                .as_str()
                .unwrap(),
        )
        .await
        .map_err(|error| -> Error {
            format!(
                "{}\n{}",
                message("feed_failed"),
                crate::network_guard::sanitize_with_limit(&error.to_string(), usize::MAX)
            )
            .into()
        })?;
        result["feed_status"] = status;
    } else if choices.network.as_deref() == Some("allowlist") {
        package_list(root)?;
    }
    if !crate::operator_output::json_requested() {
        println!("{}", message("preparing"));
    }
    let candidate = Policy::native_source(&changed, &path, None, crate::policy::current_time_ms())?;
    crate::inspection::Scanner::default().load_policy_config(
        &candidate
            .native_sensor_config()
            .ok_or("scanner configuration unavailable")?
            .map_err(|_| "inspection policy contains non-JSON values")?,
    )?;
    let live = admin(
        config,
        "/admin/policy/baseline",
        Method::GET,
        Value::Null,
        Duration::from_secs(60),
    )
    .await;
    if live.is_ok() {
        let applied = admin(
            config,
            "/admin/policy/baseline",
            Method::PUT,
            json!({"source":changed.as_str(),"expected_source":saved.as_str(),
                "expected_feed":choices.feed.as_ref().map(|name| json!({"name":name,"configuration_digest":result["selected_source"]["configuration_digest"]}))}),
            Duration::from_secs(60),
        )
        .await;
        // Inspect current state after the effect, including a lost reply. Do
        // not issue another PUT merely because its response was unavailable.
        let observed = admin(
            config,
            "/admin/policy/baseline",
            Method::GET,
            Value::Null,
            Duration::from_secs(60),
        )
        .await;
        match observed {
            Ok(status)
                if status["status"] == "active"
                    && status["saved_matches_active"] == true
                    && fs::read_to_string(&path)? == changed.as_str() =>
            {
                if choices.network.as_deref() == Some("recommended")
                    && status["list_files"][THREATS]["active_snapshot"]["unavailable"] != false
                {
                    return Err(message("active_feed_unavailable").into());
                }
                result["activation"] = json!("active");
                result["active_lists"] = status["list_files"].clone();
                result["retained_stale_source"] =
                    status["list_files"][THREATS]["active_snapshot"]["stale"].clone();
            }
            _ => {
                let current = fs::read_to_string(&path)?;
                if applied.is_err() && current != saved.as_str() && current != changed.as_str() {
                    return Err(message("changed").into());
                }
                if let Err(error) = applied {
                    return Err(format!(
                        "{}\n{}",
                        crate::network_guard::sanitize_with_limit(&error.to_string(), usize::MAX),
                        message("apply_uncertain")
                    )
                    .into());
                }
                return Err(message("apply_uncertain").into());
            }
        }
    } else {
        if crate::host_commands::proxy_live() {
            return Err(message("admin_unavailable").into());
        }
        crate::approvals::policy_transaction(
            &path,
            false,
            |current| {
                if current != saved.as_str() {
                    return Err(crate::approvals::invalid(message("changed")));
                }
                if let Some(name) = choices.feed.as_deref()
                    && crate::policy_feeds::first_use_source(root, name)
                        .map_err(|error| crate::approvals::invalid(error.to_string()))?["configuration_digest"]
                        != result["selected_source"]["configuration_digest"]
                {
                    return Err(crate::approvals::invalid(message("source_changed")));
                }
                Ok(((), changed.to_string()))
            },
            |source, _| {
                Policy::native_source(source, &path, None, crate::policy::current_time_ms())
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            },
        )?;
        result["activation"] = json!("saved; live activation unverified");
    }
    if crate::operator_output::json_requested() {
        crate::operator_output::json(&result)?;
    } else {
        if result["retained_stale_source"] == true || result["feed_status"]["stale"] == true {
            println!("{}", message("retained_stale"));
        }
        println!(
            "{}",
            cli_spec::template(
                FAMILY,
                if result["activation"] == "active" {
                    "active"
                } else {
                    "saved"
                },
                &[(
                    "command",
                    &crate::host_lifecycle::current_instance_command()?
                )]
            )
        );
    }
    Ok(true)
}

pub async fn command(config: &Path, args: &[String]) -> Result<bool, Error> {
    host_platform::in_config(config.to_owned(), async {
        if args == ["--help"] {
            print!(
                "{}",
                cli_spec::find(&["policy", "setup"])
                    .expect("compiled command")
                    .help()
            );
            return Ok(false);
        }
        let result = run_inner(config, args).await;
        if matches!(&result, Ok(false)) && !crate::operator_output::json_requested() {
            println!("{}", message("cancelled"));
        }
        result
    })
    .await
}
