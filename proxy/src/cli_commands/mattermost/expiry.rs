use super::*;
use hyper::Method;
use safeyolo_proxy::expiring_access::{ExpiringAccess, Extension};
use std::time::Duration;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

const ROUTE: &str = "/admin/expiring-access";

fn expiry_time(seconds: Option<i64>) -> String {
    seconds
        .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
        .and_then(|value| value.format(&Rfc3339).ok())
        .unwrap_or_else(|| "unknown time".into())
}

fn subject(item: &ExpiringAccess) -> String {
    let kind = match item.kind.as_str() {
        "web_publication" => "Web publication",
        "desktop_preview" => "Desktop preview",
        "test_context" => "Test context declaration",
        _ => "Grant",
    };
    let port = item
        .guest_port
        .map(|port| format!(", guest port {port}"))
        .unwrap_or_default();
    let audience = match item.audience.as_deref() {
        Some("local") => ", local",
        Some("tailnet") => ", tailnet",
        _ => "",
    };
    let scope = item
        .scope
        .as_deref()
        .map(|scope| format!(", {}", render::markdown(scope, 256)))
        .unwrap_or_default();
    format!(
        "{kind} for {}{port}{audience}{scope}",
        render::markdown(&item.agent, 128)
    )
}

impl Adapter {
    async fn expiring_access(&self) -> Result<Vec<ExpiringAccess>, Error> {
        let reply = safeyolo_proxy::native_client::admin(
            &self.native_config,
            ROUTE,
            Method::GET,
            Value::Null,
            Duration::from_secs(5),
        )
        .await
        .map_err(|_| "Host expiry state is unavailable")?;
        Ok(serde_json::from_value(reply["items"].clone())?)
    }

    async fn confirm_expiry_post(
        &self,
        room: &Room,
        post: &Value,
        hash: &str,
    ) -> Result<(), Error> {
        let id = required(post, "id")?;
        if !mm_id(id)
            || post["user_id"] != self.config.bot
            || post["channel_id"] != room.channel
            || post["root_id"] != ""
            || post["props"]["safeyolo_expiry"]["key"] != hash
        {
            return Err("Mattermost expiry warning correlation is ambiguous".into());
        }
        self.execute(
            "UPDATE expiry_warning SET post_id=?1 WHERE capability_hash=?2 AND post_id IS NULL",
            params![id, hash],
        )?;
        Ok(())
    }

    async fn retire_expiry_warning(&self, warning: &Value, message: &str) -> Result<(), Error> {
        let post = required(warning, "post_id")?;
        if !mm_id(post) {
            return Err("Stored Mattermost expiry warning post ID is invalid".into());
        }
        self.api
            .request(
                Method::PUT,
                &format!("/posts/{post}/patch"),
                json!({"message":message,"props":{"attachments":[]}}),
            )
            .await?;
        self.execute(
            "UPDATE expiry_warning SET retired=1 WHERE post_id=?1",
            [post],
        )?;
        Ok(())
    }

    pub(super) async fn warn_expiring_access(&self, room: &Room) -> Result<(), Error> {
        let settings = self
            .config
            .expiry_warnings
            .as_ref()
            .ok_or("Expiry destination is unavailable")?;
        let items = self.expiring_access().await?;
        let mut uncertain = false;
        for mut warning in self.query(
            "SELECT * FROM expiry_warning WHERE retired=0 AND channel_id=?1",
            [&room.channel],
        )? {
            let hash = required(&warning, "capability_hash")?.to_owned();
            let id = required(&warning, "item_id")?;
            let revision = required(&warning, "revision")?;
            let item = items.iter().find(|item| item.id == id);
            let unchanged = item.is_some_and(|item| item.revision.to_string() == revision);
            if warning["post_id"].is_null() {
                let posts = self
                    .api
                    .catch_up(
                        &room.channel,
                        warning["created_at"]
                            .as_i64()
                            .ok_or("Invalid warning creation time")?
                            .saturating_sub(60000),
                    )
                    .await?;
                let mut matches = posts
                    .iter()
                    .filter(|post| post["props"]["safeyolo_expiry"]["key"] == hash);
                let Some(post) = matches.next() else {
                    if unchanged {
                        uncertain = true;
                    } else {
                        self.execute(
                            "UPDATE expiry_warning SET retired=1 WHERE capability_hash=?1",
                            [&hash],
                        )?;
                    }
                    continue;
                };
                if matches.next().is_some() {
                    uncertain = true;
                    continue;
                }
                self.confirm_expiry_post(room, post, &hash).await?;
                warning["post_id"] = post["id"].clone();
            }
            if !unchanged {
                let message = if let Some(item) = item {
                    format!(
                        "{} now expires at {}.",
                        subject(item),
                        expiry_time(item.expires_at)
                    )
                } else {
                    "This SafeYOLO expiry warning is no longer active.".into()
                };
                self.retire_expiry_warning(&warning, &message).await?;
            }
        }
        let wall_now = OffsetDateTime::now_utc().unix_timestamp();
        for item in items.into_iter().filter(|item| {
            let remaining = item
                .expires_at
                .map_or(0, |end| end.saturating_sub(wall_now));
            remaining > 0 && remaining <= settings.lead_seconds
        }) {
            let revision = item.revision.to_string();
            let capability = Zeroizing::new(format!(
                "{}{}",
                Uuid::new_v4().simple(),
                Uuid::new_v4().simple()
            ));
            let hash = safeyolo_proxy::coord_setup::sha256(capability.as_bytes());
            let actions = self
                .config
                .actions
                .as_ref()
                .filter(|_| self.listener_healthy.load(Ordering::Acquire));
            let extend_seconds =
                actions.map_or(0, |_| settings.extend_seconds.min(item.max_add_seconds));
            let item_expiry = item
                .expires_at
                .ok_or("A warning requires a finite expiry")?;
            let action_expiry = actions.map_or(item_expiry, |actions| {
                item_expiry.min(wall_now.saturating_add(actions.ttl))
            });
            if self.execute(
                "INSERT OR IGNORE INTO expiry_warning(item_id,revision,channel_id,capability_hash,extend_seconds,expires_at,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                params![item.id,revision,room.channel,hash,extend_seconds,action_expiry,now()],
            )? == 0 {
                continue;
            }
            let message = format!(
                "{} expires at {}.",
                subject(&item),
                expiry_time(item.expires_at)
            );
            let mut props = json!({"safeyolo_expiry":{"key":hash}});
            if let Some(actions) = actions.filter(|_| extend_seconds > 0) {
                let duration = safeyolo_proxy::desktop_present::web::format_ttl(extend_seconds);
                let mut explanation = format!(
                    "Extend the current expiry by {duration}, until {}.",
                    expiry_time(item_expiry.checked_add(i64::from(extend_seconds)))
                );
                if action_expiry < item_expiry {
                    explanation.push_str(&format!(
                        " This button expires at {}.",
                        expiry_time(Some(action_expiry))
                    ));
                }
                props["attachments"] = json!([{"text":explanation,"actions":[{
                    "id":"extend","type":"button","name":format!("Extend by {duration}"),
                    "integration":{"url":actions.callback_url(),"context":{
                        "adapter_id":self.config.id,"capability":capability.as_str(),"action":"extend-access"
                    }}
                }]}]);
            }
            let post = self
                .api
                .request(
                    Method::POST,
                    "/posts",
                    json!({"channel_id":room.channel,"message":message,"props":props}),
                )
                .await?;
            self.confirm_expiry_post(room, &post, &hash).await?;
        }
        if uncertain {
            return Err(blocked(
                "expiry_warning_unknown",
                "A warning delivery could not be reconciled; it will not be posted again",
            ));
        }
        Ok(())
    }

    pub(super) async fn extend_access_callback(&self, payload: &Value) -> (u16, Value) {
        let context = &payload["context"];
        let invalid = || (403, json!({"error":"Expiry action is not authorized"}));
        let unavailable = || {
            (
                503,
                json!({"error":"Extension result unavailable. Inspect current expiry before retrying."}),
            )
        };
        let ended = || {
            (
                409,
                json!({"error":"This warning has expired or was retired."}),
            )
        };
        if payload["user_id"] != self.config.operator
            || context["adapter_id"] != self.config.id
            || context.as_object().is_none_or(|fields| fields.len() != 3)
            || !payload
                .get("root_id")
                .is_none_or(|value| value.is_null() || value == "")
        {
            return invalid();
        }
        let Some(channel) = payload["channel_id"].as_str().filter(|id| mm_id(id)) else {
            return invalid();
        };
        let Some(post) = payload["post_id"].as_str().filter(|id| mm_id(id)) else {
            return invalid();
        };
        let Some(capability) = context["capability"].as_str().filter(|value| hex64(value)) else {
            return invalid();
        };
        let Some(room) = self.config.expiry_warnings.as_ref().and_then(|settings| {
            self.config
                .rooms
                .iter()
                .find(|room| room.name == settings.room && room.channel == channel)
        }) else {
            return invalid();
        };
        let hash = safeyolo_proxy::coord_setup::sha256(capability.as_bytes());
        let Ok(rows) = self.query(
            "SELECT * FROM expiry_warning WHERE capability_hash=?1 AND channel_id=?2 AND post_id=?3",
            params![hash,channel,post],
        ) else { return unavailable() };
        let Some(warning) = rows.first() else {
            return invalid();
        };
        if self.verify_identity().await.is_err() || self.verify_mapping(room).await.is_err() {
            return unavailable();
        }
        if warning["renewed_until"].is_i64()
            || warning["retired"] != 0
            || warning["expires_at"]
                .as_i64()
                .is_none_or(|end| end <= OffsetDateTime::now_utc().unix_timestamp())
        {
            return match self.expiring_access().await {
                Ok(items) => match items.iter().find(|item| warning["item_id"] == item.id) {
                    Some(item) => (
                        200,
                        json!({"ephemeral_text":format!("{} currently expires at {}. This warning cannot extend it again.", subject(item), expiry_time(item.expires_at))}),
                    ),
                    None => ended(),
                },
                Err(_) => unavailable(),
            };
        }
        let Some(add_seconds) = warning["extend_seconds"]
            .as_u64()
            .filter(|seconds| *seconds > 0)
        else {
            return invalid();
        };
        let Some(revision) = warning["revision"]
            .as_str()
            .and_then(|value| value.parse::<u64>().ok())
        else {
            return unavailable();
        };
        let result = safeyolo_proxy::native_client::admin(
            &self.native_config,
            ROUTE,
            Method::POST,
            json!({"id":warning["item_id"],"revision":revision,"add_seconds":add_seconds,"mattermost_operator":self.config.operator}),
            Duration::from_secs(10),
        )
        .await;
        let Ok(body) = result else {
            if let Ok(items) = self.expiring_access().await {
                match items.iter().find(|item| warning["item_id"] == item.id) {
                    Some(item) if item.revision != revision => {
                        return (
                            409,
                            json!({"error":format!(
                                "{} now expires at {}. The previous warning cannot be reused.",
                                subject(item), expiry_time(item.expires_at)
                            )}),
                        );
                    }
                    None => return ended(),
                    _ => {}
                }
            }
            return unavailable();
        };
        let Ok(extension) = serde_json::from_value::<Extension>(body["extension"].clone()) else {
            return unavailable();
        };
        let current = extension.current;
        let mut message = format!(
            "{} now expires at {}.",
            subject(&current),
            expiry_time(current.expires_at)
        );
        if let Some(status) = body["audit_status"].as_str() {
            message.push('\n');
            message.push_str(status);
        }
        if self
            .execute(
                "UPDATE expiry_warning SET renewed_until=?1 WHERE post_id=?2",
                params![current.expires_at, post],
            )
            .is_err()
        {
            return unavailable();
        }
        let _ = self.retire_expiry_warning(warning, &message).await;
        (200, json!({"ephemeral_text":message}))
    }
}
