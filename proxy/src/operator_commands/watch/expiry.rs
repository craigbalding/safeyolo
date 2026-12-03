use super::*;
use crate::expiring_access::{ExpiringAccess, Extension};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

async fn list(config: &Path, agent: Option<&str>) -> Result<Vec<ExpiringAccess>, Error> {
    let value = native_client::admin(
        config,
        "/admin/expiring-access",
        Method::GET,
        Value::Null,
        Duration::from_secs(5),
    )
    .await?;
    let mut items: Vec<ExpiringAccess> = serde_json::from_value(value["items"].clone())?;
    items.retain(|entry| agent.is_none_or(|agent| entry.agent == agent));
    Ok(items)
}

fn timestamp(seconds: i64) -> String {
    OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .and_then(|expiry| expiry.format(&Rfc3339).ok())
        .unwrap_or_else(|| "Expiry unavailable".into())
}

fn describe(entry: &ExpiringAccess) -> String {
    let label = match entry.kind.as_str() {
        "test_context" => "Test context",
        "web_publication" => "Web publication",
        "desktop_preview" => "Desktop preview",
        _ => "Grant",
    };
    let mut description = format!("{label} for {}", safe(&entry.agent));
    if let Some(port) = entry.guest_port {
        write!(description, ", guest port {port}").unwrap();
    }
    if let Some(audience) = entry.audience.as_deref() {
        write!(description, ", {}", safe(audience)).unwrap();
    }
    if let Some(scope) = &entry.scope {
        write!(description, ", {}", safe(scope)).unwrap();
    }
    description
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
                .filter(|item| item.expires_at.saturating_sub(now) <= 3600)
            {
                let key = (entry.id.clone(), entry.revision);
                if !seen.contains(&key) {
                    writeln!(
                        notices,
                        "Expiring soon: {} at {}.",
                        describe(&entry),
                        timestamp(entry.expires_at)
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
        println!("No active items with a renewable expiry.");
        return Ok(());
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    for (index, item) in items.iter().enumerate() {
        let remaining = item.expires_at.saturating_sub(now).max(0);
        println!(
            "  {}  {} expires at {} ({} remaining)",
            index + 1,
            describe(item),
            timestamp(item.expires_at),
            crate::desktop_present::web::format_ttl(remaining.try_into().unwrap_or(u32::MAX))
        );
    }
    let Some(answer) = line(
        editor,
        "Select an item to extend [number or Enter to return]: ",
    )?
    else {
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
    let Some(input) = line(
        editor,
        "Time to add (for example 30m or 4h, Enter to cancel): ",
    )?
    else {
        return Ok(());
    };
    if input.is_empty() {
        return Ok(());
    }
    let add_seconds = match crate::desktop_present::web::parse_ttl(&input) {
        Ok(seconds) => seconds,
        Err(_) => {
            eprintln!("Enter a positive duration such as 30m, 4h or 3d, or use whole seconds.");
            return Ok(());
        }
    };
    if add_seconds > item.max_add_seconds {
        eprintln!(
            "That extension exceeds the amount available for this item. Type expiry to refresh."
        );
        return Ok(());
    }
    let new_expiry = item.expires_at.saturating_add(i64::from(add_seconds));
    let prompt = format!(
        "Extend {} until {}? [y/N]: ",
        describe(item),
        timestamp(new_expiry)
    );
    if line(editor, &prompt)?.as_deref() != Some("y") {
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
            println!(
                "{} now expires at {}.",
                describe(&extension.current),
                timestamp(extension.current.expires_at)
            );
            if let Some(status) = body["audit_status"].as_str() {
                eprintln!("{}", safe(status));
            }
        }
        Err(error) => eprintln!(
            "Extension result unavailable. Type expiry to check current state. {}",
            safe(&error.to_string())
        ),
    }
    Ok(())
}
