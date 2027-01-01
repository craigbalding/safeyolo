//! HTTP publication through the existing preview, authority and Serve owners.

use super::*;

pub use safeyolo_proxy::desktop_present::web::{
    Parameters, configuration_revision, format_ttl, invalid_parameters, parse_ttl,
};

pub(crate) async fn prerequisites(
    name: &str,
    parameters: &Parameters,
) -> Result<Route, Diagnostic> {
    parameters.validate().map_err(|_| {
        diagnostic(
            "invalid_web_publication",
            "Select a valid guest port, audience, lifetime and optional tailnet port.",
        )
    })?;
    if !available() {
        return Err(diagnostic(
            "web_publication_unavailable",
            "This host has no native guest-port transport.",
        ));
    }
    let run = crate::host_runs::observe(name).await;
    if run["port_forward"] != true {
        return Err(diagnostic(
            "guest_port_transport_unavailable",
            "The selected agent's current runtime cannot forward a guest port. Inspect agent diagnostics for this same instance and agent; no desktop or peer-support grant is needed.",
        ));
    }
    if parameters.audience == Route::Tailnet {
        crate::tailnet::available()
            .await
            .map_err(|error| tailnet_diagnostic(&error.to_string()))?;
    }
    Ok(parameters.audience)
}

pub async fn present(
    state: &crate::RuntimeState,
    agent_id: &str,
    parameters: &Parameters,
    authority: Option<PreviewAuthority>,
) -> Result<Value, Diagnostic> {
    let policy = crate::active_policy(state).map_err(|_| {
        diagnostic(
            "agent_registry_unavailable",
            "Cannot inspect the selected instance's agents.",
        )
    })?;
    let agent = policy
        .agent_name(agent_id)
        .and_then(|name| policy.agent_metadata(name).ok().flatten())
        .ok_or_else(|| {
            diagnostic(
                "agent_not_found",
                "The selected agent is no longer configured.",
            )
        })?;
    prerequisites(&agent.name, parameters).await?;
    let authority = authority.unwrap_or_else(|| {
        PreviewAuthority::OperatorUntil(
            std::time::Instant::now()
                + std::time::Duration::from_secs(u64::from(parameters.ttl_seconds)),
        )
    });
    let key = parameters.key(agent_id);
    let mut presentations = PRESENTATIONS.lock().await;
    let mut reused = false;
    if let Some(presentation) = presentations.get_mut(&key)
        && presentation.preview.is_running()
    {
        presentation.preview.add_authority(authority.clone());
        reused = true;
    }
    if !reused {
        if let Some(mut old) = presentations.remove(&key) {
            old.preview.close().await;
        }
        let tailnet_port = if parameters.audience == Route::Tailnet {
            Some(match parameters.tailnet_port {
                Some(port) => port,
                None => host_agents::reserve_tailnet_port(&agent.name)
                        .map_err(|_| diagnostic("tailnet_port_unavailable", "Cannot reserve this agent's tailnet port. Select an available --tailnet-port explicitly."))?.0,
            })
        } else {
            None
        };
        let preview = Preview::start_web(state, &agent, parameters.guest_port, tailnet_port, authority).await
            .map_err(|error| Diagnostic { code:"web_publication_failed", message:"The selected web publication could not start. Inspect the reported transport or Serve error; existing mappings were preserved.",operator_details:Some(json!({"error":error.to_string(),"agent":agent.name,"parameters":parameters})) })?;
        presentations.insert(key.clone(), Presentation { preview });
    }
    let preview = &presentations.get(&key).unwrap().preview;
    let code = if reused {
        preview.issue_unlock_code().await
    } else {
        preview.unlock_code().await
    };
    let mut result = response(agent_id, &agent.name, preview, code, reused);
    result["guest_port"] = json!(parameters.guest_port);
    result["audience"] = json!(parameters.audience);
    result["ttl_seconds"] = json!(parameters.ttl_seconds);
    result["publication_id"] = json!(key);
    Ok(result)
}

pub async fn stop(agent_id: &str, parameters: &Parameters) -> Value {
    let key = parameters.key(agent_id);
    let mut presentations = PRESENTATIONS.lock().await;
    let removed = presentations.remove(&key);
    let stopped = removed.is_some();
    if let Some(mut presentation) = removed {
        presentation.preview.close().await;
    }
    json!({"agent_id":agent_id,"guest_port":parameters.guest_port,"audience":parameters.audience,"publication_id":key,"stopped":stopped})
}

pub async fn list(agent_id: &str) -> Value {
    let mut presentations = PRESENTATIONS.lock().await;
    let mut selected = Vec::new();
    for (key, presentation) in presentations
        .iter_mut()
        .filter(|(key, _)| key.starts_with(&format!("web:{agent_id}:")))
    {
        let mut value = presentation
            .preview
            .authority_view(None)
            .unwrap_or(Value::Null);
        value["active"] = json!(presentation.preview.is_running());
        value["publication_id"] = json!(key);
        value["url"] = json!(presentation.preview.url);
        selected.push(value);
    }
    json!({"agent_id":agent_id,"publications":selected})
}

pub(super) async fn expiring_access() -> Vec<crate::expiring_access::ExpiringAccess> {
    PRESENTATIONS
        .lock()
        .await
        .values_mut()
        .filter_map(|p| {
            p.preview
                .is_running()
                .then(|| p.preview.expiring_access())
                .flatten()
        })
        .collect()
}

pub(super) async fn open_existing(id: &str) -> Option<Value> {
    let mut presentations = PRESENTATIONS.lock().await;
    presentations
        .values_mut()
        .find(|p| p.preview.expiring_access_id() == id)?
        .preview
        .open_existing()
        .await
}

pub(super) async fn extend_expiring_access(
    request: &crate::expiring_access::Extend,
) -> Result<crate::expiring_access::Extension, &'static str> {
    let mut presentations = PRESENTATIONS.lock().await;
    let presentation = presentations
        .values_mut()
        .find(|p| p.preview.expiring_access_id() == request.id)
        .ok_or("The preview ended or was replaced. Refresh active shares.")?;
    if !presentation.preview.is_running() {
        return Err("The preview ended or was replaced. Refresh active shares.");
    }
    presentation.preview.extend_expiring_access(request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_ttl_accepts_units_and_whole_seconds() {
        for (input, seconds) in [
            ("60", 60),
            ("1s", 1),
            ("30m", 1800),
            ("4h", 14400),
            ("3d", 259200),
        ] {
            assert_eq!(parse_ttl(input), Ok(seconds));
        }
        for input in [
            "",
            "h",
            "0",
            "0h",
            "-1d",
            "1.5h",
            "1w",
            "49711d",
            "4294967296",
        ] {
            assert!(parse_ttl(input).is_err(), "{input}");
        }
        assert_eq!(format_ttl(3600), "1 hour");
        assert_eq!(format_ttl(14400), "4 hours");
        assert_eq!(format_ttl(259200), "3 days");
        assert_eq!(format_ttl(61), "61 seconds");
    }

    #[test]
    fn web_publication_allows_an_operator_lifetime_beyond_desktop_limit() {
        let mut parameters: Parameters = serde_json::from_value(json!({
            "guest_port":3000,"audience":"local","ttl_seconds":172800
        }))
        .unwrap();
        assert!(parameters.validate().is_ok());
        parameters.ttl_seconds = 0;
        assert!(parameters.validate().is_err());
    }
}
