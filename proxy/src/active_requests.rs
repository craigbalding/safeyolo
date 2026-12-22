//! Lightweight in-memory tracker for in-flight HTTP requests.
//!
//! Gives `safeyolo status` and `safeyolo doctor` live visibility into active
//! or hanging requests even when ordinary 2xx requests only emit their
//! canonical audit record at completion.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use serde_json::{Value, json};

const SHARDS: usize = 16;

struct Entry {
    request_id: String,
    agent: Option<String>,
    method: String,
    host: String,
    stage: &'static str,
    started_at: Instant,
}

pub(crate) struct ActiveRequests {
    next_id: AtomicU64,
    shards: [Mutex<HashMap<u64, Entry>>; SHARDS],
}

impl Default for ActiveRequests {
    fn default() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }
    }
}

impl ActiveRequests {
    pub(crate) fn track(
        self: &Arc<Self>,
        request_id: &str,
        agent: Option<&str>,
        method: &str,
        host: &str,
        stage: &'static str,
    ) -> ActiveRequestGuard {
        let token = self.next_id.fetch_add(1, Ordering::Relaxed);
        let shard = (token as usize) & (SHARDS - 1);
        let entry = Entry {
            request_id: request_id.to_owned(),
            agent: agent.map(str::to_owned),
            method: method.to_owned(),
            host: host.to_owned(),
            stage,
            started_at: Instant::now(),
        };
        self.shards[shard]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(token, entry);
        ActiveRequestGuard {
            owner: Arc::clone(self),
            token,
        }
    }

    pub(crate) fn set_stage(&self, token: u64, stage: &'static str) {
        let shard = (token as usize) & (SHARDS - 1);
        if let Some(entry) = self.shards[shard]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&token)
        {
            entry.stage = stage;
        }
    }

    fn remove(&self, token: u64) {
        let shard = (token as usize) & (SHARDS - 1);
        self.shards[shard]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&token);
    }

    pub(crate) fn snapshot(&self, max_items: usize) -> Value {
        let mut items = Vec::new();
        let mut total = 0usize;
        let now = Instant::now();
        for shard in &self.shards {
            let map = shard.lock().unwrap_or_else(|e| e.into_inner());
            total += map.len();
            for entry in map.values() {
                if items.len() < max_items {
                    items.push(json!({
                        "request_id": entry.request_id,
                        "agent": entry.agent,
                        "method": entry.method,
                        "host": entry.host,
                        "stage": entry.stage,
                        "age_ms": now.saturating_duration_since(entry.started_at).as_millis() as u64,
                    }));
                }
            }
        }
        items.sort_by(|a, b| {
            b["age_ms"]
                .as_u64()
                .unwrap_or(0)
                .cmp(&a["age_ms"].as_u64().unwrap_or(0))
        });
        json!({
            "count": total,
            "requests": items,
        })
    }
}

pub(crate) struct ActiveRequestGuard {
    owner: Arc<ActiveRequests>,
    token: u64,
}

impl ActiveRequestGuard {
    pub(crate) fn set_stage(&self, stage: &'static str) {
        self.owner.set_stage(self.token, stage);
    }
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        self.owner.remove(self.token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_stage_transitions_and_clears_on_drop() {
        let active = Arc::new(ActiveRequests::default());
        assert_eq!(active.snapshot(10)["count"], 0);
        let guard = active.track(
            "req-1",
            Some("alice"),
            "POST",
            "api.example.invalid",
            "policy",
        );
        assert_eq!(active.snapshot(10)["count"], 1);
        assert_eq!(active.snapshot(10)["requests"][0]["stage"], "policy");
        guard.set_stage("upstream_wait");
        assert_eq!(active.snapshot(10)["requests"][0]["stage"], "upstream_wait");
        drop(guard);
        assert_eq!(active.snapshot(10)["count"], 0);
    }
}
