use super::*;
use safeyolo_proxy::calendar_time::{
    ParsedTime, WorkHours, format_human_remaining, format_local_echo, local_now,
    parse_natural_time, to_local,
};
use safeyolo_proxy::expiring_access::{ExpiringAccess, Extension};
use time::OffsetDateTime;

async fn list(config: &Path, agent: Option<&str>) -> Result<Vec<ExpiringAccess>, Error> {
    let route = agent.map_or_else(
        || "/admin/expiring-access".into(),
        |name| {
            format!(
                "/admin/expiring-access?agent={}",
                safeyolo_proxy::coord_tools::segment(name)
            )
        },
    );
    let value = native_client::admin(
        config,
        &route,
        Method::GET,
        Value::Null,
        Duration::from_secs(5),
    )
    .await?;
    let mut items: Vec<ExpiringAccess> = serde_json::from_value(value["items"].clone())?;
    items.retain(|entry| agent.is_none_or(|agent| entry.agent == agent));
    Ok(items)
}

fn format_local_timestamp(seconds: i64) -> String {
    OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .map(|dt| {
            let local = to_local(dt);
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}",
                local.year(),
                u8::from(local.month()),
                local.day(),
                local.hour(),
                local.minute()
            )
        })
        .unwrap_or_else(|| "unknown time".into())
}

pub(crate) fn human_scope(entry: &ExpiringAccess) -> String {
    if let Some(scope) = entry.scope.as_deref() {
        let parts: Vec<&str> = scope.splitn(3, ' ').collect();
        if let ["github-git", method, path] = parts.as_slice() {
            if let Some(repo) = path.strip_prefix('/').and_then(|rest| {
                rest.strip_suffix(".git/git-receive-pack")
                    .or_else(|| rest.strip_suffix("/git-receive-pack"))
            }) {
                return format!("push {}", safe(repo));
            }
            if let Some(repo) = path.strip_prefix('/').and_then(|rest| {
                rest.strip_suffix(".git/git-upload-pack")
                    .or_else(|| rest.strip_suffix("/git-upload-pack"))
                    .or_else(|| rest.strip_suffix(".git/info/refs"))
            }) {
                return format!("fetch {}", safe(repo));
            }
            return format!("github-git {} {}", safe(method), safe(path));
        }
        return safe(scope);
    }
    let label = match entry.kind.as_str() {
        "test_context" => "test context",
        "web_publication" => "web publication",
        "desktop_preview" => "desktop preview",
        _ => "grant",
    };
    let mut description = label.to_owned();
    if let Some(port) = entry.guest_port {
        write!(description, " port {port}").unwrap();
    }
    if let Some(audience) = entry.audience.as_deref() {
        write!(description, " ({})", safe(audience)).unwrap();
    }
    description
}

pub(crate) fn should_warn_expiring(entry: &ExpiringAccess, now: i64) -> bool {
    let Some(end) = entry.expires_at else {
        return false;
    };
    let remaining = end.saturating_sub(now);
    if remaining <= 0 {
        return false;
    }
    // Warn only when remaining time is <= 10m (or < 15% of original lifetime for shorter grants, floor 60s).
    let threshold = match entry.created_at {
        Some(created) if end > created => {
            let pct15 = ((end - created) as f64 * 0.15) as i64;
            pct15.clamp(60, 600)
        }
        _ => 600,
    };
    remaining <= threshold
}

pub(super) async fn notify(
    config: PathBuf,
    agent: Option<String>,
    mut printer: impl ExternalPrinter,
) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    loop {
        if let Ok(items) = list(&config, agent.as_deref()).await {
            let now = OffsetDateTime::now_utc().unix_timestamp();
            let mut notices = String::new();
            let mut current = BTreeSet::new();
            for entry in items
                .into_iter()
                .filter(|item| should_warn_expiring(item, now))
            {
                let key = (entry.id.clone(), entry.revision);
                if !seen.contains(&key) {
                    let end = entry.expires_at.expect("finite expiry warning");
                    let remaining = format_human_remaining(end.saturating_sub(now));
                    writeln!(
                        notices,
                        "Expiring soon: {} · {} ({remaining}, at {}).",
                        safe(&entry.agent),
                        human_scope(&entry),
                        format_local_timestamp(end)
                    )
                    .unwrap();
                }
                current.insert(key);
            }
            seen = current;
            if !notices.is_empty() {
                notices.push_str("Type expiry to review or extend.\n");
                printer.print(notices)?;
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

pub(super) fn review(
    config: &Path,
    agent: Option<&str>,
    editor: &mut DefaultEditor,
    handle: &tokio::runtime::Handle,
) -> Result<(), Error> {
    let items = match handle.block_on(list(config, agent)) {
        Ok(items) => items,
        Err(error) => {
            eprintln!(
                "Expiring access could not be loaded. {}",
                safe(&error.to_string())
            );
            return Ok(());
        }
    };
    if items.is_empty() {
        println!("No active expiring access.");
        return Ok(());
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let labels: Vec<String> = items
        .iter()
        .map(|item| format!("{} · {}", safe(&item.agent), human_scope(item)))
        .collect();
    let max_width = labels
        .iter()
        .map(|label| label.chars().count())
        .max()
        .unwrap_or(0)
        .min(54);
    for (index, (item, label)) in items.iter().zip(&labels).enumerate() {
        let timing = match item.expires_at {
            Some(expires_at) => format_human_remaining(expires_at.saturating_sub(now).max(0)),
            None => item
                .end_condition
                .as_deref()
                .unwrap_or("session ends")
                .to_owned(),
        };
        let suffix = if item.max_add_seconds == 0 || item.expires_at.is_none() {
            "  [cannot extend]"
        } else {
            ""
        };
        println!("  {}  {label:<max_width$}  {timing}{suffix}", index + 1);
    }
    let Some(answer) = line(editor, "Extend which item? [number, or Enter to return]: ")? else {
        return Ok(());
    };
    if answer.is_empty() {
        return Ok(());
    }
    let Some(item) = answer
        .parse::<usize>()
        .ok()
        .and_then(|index| index.checked_sub(1))
        .and_then(|index| items.get(index))
    else {
        eprintln!("Select a displayed item number.");
        return Ok(());
    };
    let Some(current_expires_at) = item.expires_at else {
        eprintln!("This item cannot be extended.");
        return Ok(());
    };
    if item.max_add_seconds == 0 {
        eprintln!("This item cannot be extended.");
        return Ok(());
    }
    let Some(input) = line(
        editor,
        "Extend by duration or until time (e.g. 30m, 4h, 1d, fri 5pm; Enter to cancel): ",
    )?
    else {
        return Ok(());
    };
    if input.is_empty() {
        return Ok(());
    }
    let now_local = local_now();
    let add_seconds: u32 = if let Some(dur) =
        safeyolo_proxy::calendar_time::parse_duration_seconds(&input)
    {
        let Ok(secs) = u32::try_from(dur) else {
            eprintln!(
                "That extension exceeds the maximum allowed for this item. Type expiry to refresh."
            );
            return Ok(());
        };
        secs
    } else if let Ok(seconds) = safeyolo_proxy::desktop_present::web::parse_ttl(&input) {
        seconds
    } else {
        match parse_natural_time(&input, now_local, WorkHours::default()) {
            Ok(ParsedTime::At(target)) => {
                let delta = target.unix_timestamp().saturating_sub(current_expires_at);
                if delta <= 0 {
                    eprintln!("That time is not later than the current expiry.");
                    return Ok(());
                }
                let Ok(secs) = u32::try_from(delta) else {
                    eprintln!(
                        "That extension exceeds the maximum allowed for this item. Type expiry to refresh."
                    );
                    return Ok(());
                };
                secs
            }
            Ok(ParsedTime::Never) => {
                eprintln!("Enter a finite duration or time such as 30m, 4h, 1d, or fri 5pm.");
                return Ok(());
            }
            Err(err) => {
                eprintln!("{err}");
                return Ok(());
            }
        }
    };
    if add_seconds == 0 || add_seconds > item.max_add_seconds {
        eprintln!(
            "That extension exceeds the maximum allowed for this item. Type expiry to refresh."
        );
        return Ok(());
    }
    let new_expiry = current_expires_at.saturating_add(i64::from(add_seconds));
    let new_dt = OffsetDateTime::from_unix_timestamp(new_expiry)
        .map(to_local)
        .unwrap_or(now_local);
    let prompt = format!(
        "Extend {} · {} until {}? [y/N]: ",
        safe(&item.agent),
        human_scope(item),
        format_local_echo(new_dt, now_local)
    );
    let confirm = line(editor, &prompt)?;
    if !matches!(confirm.as_deref(), Some("y" | "yes")) {
        return Ok(());
    }
    let result = handle.block_on(native_client::admin(
        config,
        "/admin/expiring-access",
        Method::POST,
        json!({"id":item.id,"revision":item.revision,"add_seconds":add_seconds}),
        Duration::from_secs(5),
    ));
    match result {
        Ok(body) => {
            let extension: Extension = serde_json::from_value(body["extension"].clone())?;
            let end = extension
                .current
                .expires_at
                .ok_or("Renewal returned no expiry")?;
            let rem = format_human_remaining(
                end.saturating_sub(OffsetDateTime::now_utc().unix_timestamp()),
            );
            println!(
                "Extended {} · {} ({rem}, until {}).",
                safe(&extension.current.agent),
                human_scope(&extension.current),
                format_local_timestamp(end)
            );
            if let Some(status) = body["audit_status"].as_str() {
                eprintln!("{}", safe(status));
            }
        }
        Err(error) => {
            eprintln!(
                "Extension result unavailable. Type expiry to check current state. {}",
                safe(&error.to_string())
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(
        scope: &str,
        created_at: Option<i64>,
        expires_at: Option<i64>,
    ) -> ExpiringAccess {
        ExpiringAccess {
            id: "gateway-grant:grt-1".into(),
            revision: 1,
            kind: "gateway_grant".into(),
            agent: "dron".into(),
            expires_at,
            end_condition: None,
            guest_port: None,
            audience: None,
            max_add_seconds: 86_400,
            created_at,
            scope: Some(scope.into()),
        }
    }

    #[test]
    fn git_wire_protocol_scopes_render_as_human_actions() {
        let push = sample_entry(
            "github-git POST /owner/repo.git/git-receive-pack",
            None,
            Some(1000),
        );
        assert_eq!(human_scope(&push), "push owner/repo");
        let fetch = sample_entry("github-git GET /owner/repo.git/info/refs", None, Some(1000));
        assert_eq!(human_scope(&fetch), "fetch owner/repo");
    }

    #[test]
    fn freshly_approved_one_hour_grant_does_not_immediately_warn() {
        let now = 1_700_000_013;
        let entry = sample_entry(
            "github-git POST /owner/repo.git/git-receive-pack",
            Some(1_700_000_000),
            Some(1_700_003_600),
        );
        assert!(!should_warn_expiring(&entry, now));
        // Warns once <= 9 minutes (15% of 1h) remain.
        assert!(should_warn_expiring(&entry, 1_700_003_100));
    }
}
