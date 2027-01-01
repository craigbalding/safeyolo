use super::{Error, Outcome, ParsedBody, read_json, response};
use bytes::Bytes;
use hyper::{Method, Request, StatusCode, body::Body};
use safeyolo_proxy::{
    RuntimeState,
    audit::{Event, Kind, Severity, Writer},
    expiring_access::Extend,
};
use serde_json::json;
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

pub(super) async fn respond<B: Body<Data = Bytes>>(
    request: Request<B>,
    state: Option<&RuntimeState>,
    audit: Option<&Arc<Writer>>,
    previews_only: bool,
) -> Result<Outcome, Error> {
    let (Some(state), Some(audit)) = (state, audit) else {
        return Ok(response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"Expiring access is unavailable."}),
        ));
    };
    if previews_only && request.method() == Method::GET {
        #[cfg(feature = "host-lifecycle")]
        let items: Vec<_> = safeyolo_host_lifecycle::desktop_present::expiring_access()
            .await
            .into_iter()
            .map(|item| {
                let revision = item.revision.to_string();
                let mut view = json!(item);
                view["revision"] = json!(revision);
                view
            })
            .collect();
        #[cfg(not(feature = "host-lifecycle"))]
        let items: Vec<serde_json::Value> = Vec::new();
        return Ok(response(StatusCode::OK, json!({"items":items})));
    }
    if request.method() == Method::GET {
        let agent = request
            .uri()
            .query()
            .unwrap_or("")
            .split('&')
            .find_map(|field| field.strip_prefix("agent="))
            .map(super::services::decode_name)
            .transpose()?;
        let runtime = match state.read() {
            Ok(runtime) => runtime.clone(),
            Err(_) => {
                return Ok(response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error":"Expiring access is unavailable."}),
                ));
            }
        };
        let Ok(mut items) = runtime.test_context.expiring_declarations(
            safeyolo_proxy::declaration_time(),
            OffsetDateTime::now_utc().unix_timestamp(),
        ) else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"Test-context declarations are unavailable."}),
            ));
        };
        if let Some(policy) = &runtime.policy {
            items.extend(safeyolo_proxy::expiring_access::policy_grants(
                &runtime,
                policy,
                agent.as_deref(),
            ));
            if let Some(store) = &runtime.gateway_grants {
                match store.expiring_access(&runtime, policy) {
                    Ok(grants) => items.extend(grants),
                    Err(_) => {
                        return Ok(response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            json!({"error":"Gateway grant expiry is unavailable."}),
                        ));
                    }
                }
            }
        }
        #[cfg(feature = "host-lifecycle")]
        items.extend(safeyolo_host_lifecycle::desktop_present::expiring_access().await);
        items.retain(|entry| agent.as_ref().is_none_or(|name| &entry.agent == name));
        items.sort_by_key(|item| item.expires_at);
        return Ok(response(StatusCode::OK, json!({"items":items})));
    }
    if request.method() != Method::POST {
        return Ok(response(
            StatusCode::METHOD_NOT_ALLOWED,
            json!({"error":"Use GET to inspect or POST to extend expiring access."}),
        ));
    }
    let mut body = match read_json(request).await? {
        ParsedBody::Terminal(outcome) => return Ok(outcome),
        ParsedBody::Absent => serde_json::Value::Null,
        ParsedBody::Value(data) => data.0.clone(),
    };
    if previews_only {
        if let Some(revision) = body["revision"]
            .as_str()
            .and_then(|value| value.parse::<u64>().ok())
        {
            body["revision"] = json!(revision);
        }
        if !body["id"]
            .as_str()
            .is_some_and(|id| id.starts_with("preview:"))
            || !body["mattermost_operator"].is_null()
        {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"Choose a current share to extend."}),
            ));
        }
    }
    let Ok(extension) = serde_json::from_value::<Extend>(body) else {
        return Ok(response(
            StatusCode::BAD_REQUEST,
            json!({"error":"Supply id, revision and add_seconds from an expiry review."}),
        ));
    };
    if extension.add_seconds == 0 {
        return Ok(response(
            StatusCode::BAD_REQUEST,
            json!({"error":"Choose a positive extension."}),
        ));
    }
    if extension.mattermost_operator.as_deref().is_some_and(|id| {
        id.len() != 26
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    }) {
        return Ok(response(
            StatusCode::BAD_REQUEST,
            json!({"error":"Invalid Mattermost operator attribution."}),
        ));
    }
    let result = if extension.id.starts_with("preview:") {
        #[cfg(feature = "host-lifecycle")]
        {
            safeyolo_host_lifecycle::desktop_present::extend_expiring_access(&extension)
                .await
                .map_err(str::to_owned)
        }
        #[cfg(not(feature = "host-lifecycle"))]
        {
            Err("Desktop presentation is unavailable.".to_owned())
        }
    } else if extension.id.starts_with("policy-grant:") {
        safeyolo_proxy::expiring_access::extend_policy_grant(state, &extension)
            .map_err(|error| error.to_string())
    } else if extension.id.starts_with("gateway-grant:") {
        let runtime = match state.read() {
            Ok(runtime) => runtime.clone(),
            Err(_) => {
                return Ok(response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error":"Expiring access is unavailable."}),
                ));
            }
        };
        let (Some(store), Some(policy), Some(path)) = (
            runtime.gateway_grants.as_ref(),
            runtime.policy.as_ref(),
            runtime.config.policy_file.as_ref(),
        ) else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"Gateway grants are unavailable."}),
            ));
        };
        let mut activate = safeyolo_proxy::native_policy_activation(state, path.clone());
        store
            .extend_expiring_access(&runtime, policy, &extension, &mut activate)
            .map_err(|error| error.to_string())
    } else if let Some(id) = extension
        .id
        .strip_prefix("test-context:")
        .and_then(|id| Uuid::parse_str(id).ok())
    {
        match state.read() {
            Ok(runtime) => runtime
                .test_context
                .extend_declaration(
                    id,
                    extension.revision,
                    extension.add_seconds,
                    safeyolo_proxy::declaration_time(),
                    OffsetDateTime::now_utc().unix_timestamp(),
                )
                .map_err(|error| error.to_string()),
            Err(_) => {
                return Ok(response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error":"Expiring access is unavailable."}),
                ));
            }
        }
    } else {
        return Ok(response(
            StatusCode::BAD_REQUEST,
            json!({"error":"Select an entry from expiring access."}),
        ));
    };
    let result = match result {
        Ok(result) => result,
        Err(error) => {
            return Ok(response(
                StatusCode::CONFLICT,
                json!({"error":error.to_string()}),
            ));
        }
    };
    let mut event = Event::new(
        "admin.expiring_access_extended",
        Kind::Admin,
        Severity::Medium,
        "Extended expiring access",
    );
    event.details = json!({"operator":"operator", "mattermost_operator":extension.mattermost_operator, "extension":result}).into();
    let mut body = json!({"extension":result});
    if audit.emit_confirmed(event).await.is_err() {
        body["audit_status"] = json!("Renewed, but the audit write could not be confirmed.");
    }
    Ok(response(StatusCode::OK, body))
}
