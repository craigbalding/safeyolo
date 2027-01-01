//! Live binding between temporary approval grants and native Coord `Work` items.
//!
//! Work-scoped grants recheck the bound work item's live state at admission
//! through a read-only Coord SQLite read. Completing, cancelling, releasing,
//! reassigning, or expiring the claim immediately ends future authority without
//! relying on policy reload or background cleanup.

use std::path::PathBuf;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::Work;
use crate::{coord_rooms, policy::Policy};

const MAX_ACTIVE_WORK_ITEMS: usize = 20;

/// Canonical identity binding a grant to one active native Coord `Work` item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkBinding {
    pub work_id: String,
    pub room_id: String,
    pub agent_id: String,
    pub claim_generation: i64,
    pub was_claimed: bool,
}

/// Active assigned or claimed Coord `Work` item surfaced to operators in `watch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveWorkItem {
    pub work_id: String,
    pub room_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    pub state: String,
    pub claim_generation: i64,
    pub short_label: String,
}

impl WorkBinding {
    pub fn validate(&self) -> Result<(), String> {
        if self.work_id.trim().is_empty()
            || self.room_id.trim().is_empty()
            || self.agent_id.trim().is_empty()
            || self.claim_generation < 0
        {
            return Err("work binding requires nonempty work_id, room_id, agent_id and nonnegative claim_generation".into());
        }
        Ok(())
    }

    /// Recheck live Coord `Work` state at admission. Fails closed if Coord is
    /// unavailable, the work item is missing, terminal, reassigned, released,
    /// continued into a new generation, or its claim has expired.
    pub fn is_active(&self, policy: &Policy) -> bool {
        self.is_active_at(policy, coord_rooms::now())
    }

    pub fn is_active_at(&self, policy: &Policy, now_ms: i64) -> bool {
        let Some(db_path) = coord_db_path(policy) else {
            return false;
        };
        self.is_active_at_db(&db_path, now_ms)
    }

    pub fn is_active_at_db(&self, db_path: &std::path::Path, now_ms: i64) -> bool {
        if self.validate().is_err() {
            return false;
        }
        let Ok(conn) = coord_rooms::open_read_only_db(db_path) else {
            return false;
        };
        self.is_active_in_conn(&conn, now_ms)
    }

    pub fn is_active_in_conn(&self, conn: &Connection, now_ms: i64) -> bool {
        if self.validate().is_err() {
            return false;
        }
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT room_id, state, document_json FROM coord_work WHERE work_id = ?1",
                params![&self.work_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .ok()
            .flatten();
        let Some((room_id, state, document_json)) = row else {
            return false;
        };
        if room_id != self.room_id {
            return false;
        }
        let Ok(work) = serde_json::from_str::<Work>(&document_json) else {
            return false;
        };
        if work.state != state || work.work_id != self.work_id || work.room_id != self.room_id {
            return false;
        }
        if self.was_claimed {
            work.state == "claimed"
                && work.claim_agent_id.as_deref() == Some(self.agent_id.as_str())
                && work.claim_generation == self.claim_generation
                && work.claim_expires_at.is_none_or(|exp| exp > now_ms)
        } else {
            let still_open_assigned = work.state == "open"
                && work.claim_generation == self.claim_generation
                && work
                    .assignee
                    .as_ref()
                    .is_some_and(|p| p.kind == "agent" && p.id == self.agent_id);
            let claimed_by_assignee = work.state == "claimed"
                && work.claim_agent_id.as_deref() == Some(self.agent_id.as_str())
                && self
                    .claim_generation
                    .checked_add(1)
                    .is_some_and(|next| work.claim_generation == next)
                && work.claim_expires_at.is_none_or(|exp| exp > now_ms);
            still_open_assigned || claimed_by_assignee
        }
    }

    pub fn short_label(&self) -> String {
        short_work_label(&self.work_id, None)
    }
}

/// Produce a concise `#<id>` label for Tier-1 prompts (preferring an issue/PR
/// number from `external_ref` when present, otherwise a short `work_id` prefix).
pub fn short_work_label(work_id: &str, external_ref: Option<&str>) -> String {
    if let Some(ext) = external_ref.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(digits) = ext
            .strip_prefix('#')
            .filter(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        {
            return format!("#{digits}");
        }
        if ext.bytes().all(|b| b.is_ascii_digit()) {
            return format!("#{ext}");
        }
        let cleaned = ext
            .split(['?', '#'])
            .next()
            .unwrap_or(ext)
            .trim_end_matches('/');
        let mut segments = cleaned.rsplit('/');
        if let (Some(num), Some(kind)) = (segments.next(), segments.next())
            && matches!(kind, "issues" | "pull" | "pulls")
            && !num.is_empty()
            && num.bytes().all(|b| b.is_ascii_digit())
        {
            return format!("#{num}");
        }
    }
    let trimmed = work_id.strip_prefix("work-").unwrap_or(work_id);
    if trimmed.chars().count() <= 10 {
        format!("#{trimmed}")
    } else {
        let prefix: String = trimmed.chars().take(8).collect();
        format!("#{prefix}")
    }
}

pub fn coord_db_path_for_root(root: &std::path::Path) -> PathBuf {
    coord_rooms::directory(root)
        .ok()
        .map(|dir| dir.join("v0.db"))
        .unwrap_or_else(|| root.join("data/coord/v0.db"))
}

pub fn coord_db_path(policy: &Policy) -> Option<PathBuf> {
    policy.identity_root().map(coord_db_path_for_root)
}

/// List active (`claimed` or `open`) native Coord `Work` items currently held by
/// or assigned to `agent_id`. Returns an empty list if Coord is not initialized.
pub fn active_work_for_agent(policy: &Policy, agent_id: &str) -> Vec<ActiveWorkItem> {
    active_work_for_agent_at(policy, agent_id, coord_rooms::now())
}

pub fn active_work_for_agent_at(
    policy: &Policy,
    agent_id: &str,
    now_ms: i64,
) -> Vec<ActiveWorkItem> {
    if agent_id.trim().is_empty() {
        return Vec::new();
    }
    let Some(db_path) = coord_db_path(policy) else {
        return Vec::new();
    };
    let Ok(conn) = coord_rooms::open_read_only_db(&db_path) else {
        return Vec::new();
    };
    active_work_for_agent_in_conn(&conn, agent_id, now_ms)
}

pub fn active_work_for_agent_in_conn(
    conn: &Connection,
    agent_id: &str,
    now_ms: i64,
) -> Vec<ActiveWorkItem> {
    let Ok(mut stmt) = conn.prepare(
        "SELECT document_json FROM coord_work
         WHERE (state = 'claimed' AND json_extract(document_json, '$.claim_agent_id') = ?1)
            OR (state = 'open'
                AND json_extract(document_json, '$.assignee.kind') = 'agent'
                AND json_extract(document_json, '$.assignee.id') = ?1)
         ORDER BY CASE WHEN state = 'claimed' THEN 0 ELSE 1 END,
                  json_extract(document_json, '$.updated_at') DESC,
                  work_id ASC
         LIMIT ?2",
    ) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map(params![agent_id, MAX_ACTIVE_WORK_ITEMS as i64], |r| {
        r.get::<_, String>(0)
    }) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for doc in rows.flatten() {
        let Ok(work) = serde_json::from_str::<Work>(&doc) else {
            continue;
        };
        if work.state == "claimed" && work.claim_expires_at.is_some_and(|exp| exp <= now_ms) {
            continue;
        }
        let short_label = short_work_label(&work.work_id, work.external_ref.as_deref());
        items.push(ActiveWorkItem {
            work_id: work.work_id,
            room_id: work.room_id,
            title: work.title,
            external_ref: work.external_ref,
            state: work.state,
            claim_generation: work.claim_generation,
            short_label,
        });
    }
    items
}

/// Bind a new approval grant to an active native Coord `Work` item assigned to
/// or claimed by `agent_id`.
pub fn bind_work_for_agent(
    policy: &Policy,
    work_id: &str,
    agent_id: &str,
) -> Result<WorkBinding, String> {
    bind_work_for_agent_at(policy, work_id, agent_id, coord_rooms::now())
}

pub fn bind_work_for_agent_at(
    policy: &Policy,
    work_id: &str,
    agent_id: &str,
    now_ms: i64,
) -> Result<WorkBinding, String> {
    let work_id = work_id.trim();
    if work_id.is_empty() || agent_id.trim().is_empty() {
        return Err("work_id and agent_id must be nonempty".into());
    }
    let db_path =
        coord_db_path(policy).ok_or_else(|| "Coord work store is unavailable".to_owned())?;
    let conn = coord_rooms::open_read_only_db(&db_path)
        .map_err(|_| "Coord work store is unavailable".to_owned())?;
    bind_work_for_agent_in_conn(&conn, work_id, agent_id, now_ms)
}

pub fn bind_work_for_agent_in_conn(
    conn: &Connection,
    work_id: &str,
    agent_id: &str,
    now_ms: i64,
) -> Result<WorkBinding, String> {
    let row: Option<(String, String, String)> = conn
        .query_row(
            "SELECT room_id, state, document_json FROM coord_work WHERE work_id = ?1",
            params![work_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| format!("Coord work store error: {e}"))?;
    let Some((room_id, state, document_json)) = row else {
        return Err(format!("Coord work item {work_id} not found"));
    };
    let work: Work =
        serde_json::from_str(&document_json).map_err(|_| "stored Coord work item is invalid")?;
    if work.state != state || work.room_id != room_id {
        return Err("Coord work item state is inconsistent".into());
    }
    match work.state.as_str() {
        "done" => Err(format!("Coord work item {work_id} is already completed")),
        "cancelled" => Err(format!("Coord work item {work_id} is already cancelled")),
        "claimed" => {
            if work.claim_agent_id.as_deref() != Some(agent_id) {
                return Err(format!(
                    "Coord work item {work_id} is claimed by another agent"
                ));
            }
            if work.claim_expires_at.is_some_and(|exp| exp <= now_ms) {
                return Err(format!("Coord work item {work_id} claim has expired"));
            }
            Ok(WorkBinding {
                work_id: work.work_id,
                room_id: work.room_id,
                agent_id: agent_id.to_owned(),
                claim_generation: work.claim_generation,
                was_claimed: true,
            })
        }
        "open" => {
            if !work
                .assignee
                .as_ref()
                .is_some_and(|p| p.kind == "agent" && p.id == agent_id)
            {
                return Err(format!(
                    "Coord work item {work_id} is not assigned to the requesting agent"
                ));
            }
            Ok(WorkBinding {
                work_id: work.work_id,
                room_id: work.room_id,
                agent_id: agent_id.to_owned(),
                claim_generation: work.claim_generation,
                was_claimed: false,
            })
        }
        _ => Err(format!("Coord work item {work_id} is not active")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coord_rooms::work::{Actor, Mutation, mutate, subjects::Principal};
    use serde_json::json;
    use std::fs;

    fn setup_coord() -> (tempfile::TempDir, Connection) {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("data")).unwrap();
        fs::write(root.path().join("data/instance_id"), "sy-test-instance").unwrap();
        fs::write(
            root.path().join("config.toml"),
            format!("data_dir = {:?}\n", root.path().join("data")),
        )
        .unwrap();
        coord_rooms::bootstrap(root.path()).unwrap();
        let conn = coord_rooms::open(root.path()).unwrap();
        conn.execute("INSERT INTO rooms VALUES('rm-dev','dev',0)", [])
            .unwrap();
        for agent_id in ["ag-alice", "ag-bob"] {
            conn.execute(
                "INSERT INTO memberships(room_id,principal_kind,principal_id,permissions,granted_at) VALUES('rm-dev','agent',?1,'send,receive',1)",
                params![agent_id],
            )
            .unwrap();
        }
        (root, conn)
    }

    fn create_work(
        conn: &mut Connection,
        title: &str,
        external_ref: Option<&str>,
        assignee: Option<&str>,
    ) -> serde_json::Value {
        mutate(
            None,
            conn,
            "dev",
            Actor::Operator,
            Mutation::Create {
                title: title.into(),
                external_ref: external_ref.map(str::to_owned),
                assignee: assignee.map(|id| Principal {
                    kind: "agent".into(),
                    id: id.into(),
                }),
                factory: None,
            },
            None,
        )
        .unwrap()["work"]
            .clone()
    }

    #[test]
    fn short_work_label_prefers_external_issue_number_and_truncates_uuid_work_ids() {
        assert_eq!(
            short_work_label(
                "work-0123456789abcdef0123456789abcdef",
                Some("https://github.com/craigbalding/safeyolo/issues/2285"),
            ),
            "#2285"
        );
        assert_eq!(
            short_work_label(
                "work-0123456789abcdef0123456789abcdef",
                Some("https://github.com/craigbalding/safeyolo/pull/42/"),
            ),
            "#42"
        );
        assert_eq!(short_work_label("work-abc", Some("#99")), "#99");
        assert_eq!(
            short_work_label("work-0123456789abcdef0123456789abcdef", None),
            "#01234567"
        );
        assert_eq!(short_work_label("work-42", None), "#42");
    }

    #[test]
    fn open_assigned_work_transitions_to_claimed_and_revokes_on_completion_or_continuation() {
        let (_root, mut conn) = setup_coord();
        let created = create_work(
            &mut conn,
            "Implement work-scoped grants",
            Some("https://github.com/craigbalding/safeyolo/issues/2285"),
            Some("ag-alice"),
        );
        let wid = created["work_id"].as_str().unwrap();

        let active = active_work_for_agent_in_conn(&conn, "ag-alice", 1000);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].short_label, "#2285");
        assert!(active_work_for_agent_in_conn(&conn, "ag-bob", 1000).is_empty());

        let binding = bind_work_for_agent_in_conn(&conn, wid, "ag-alice", 1000).unwrap();
        assert!(!binding.was_claimed);
        assert!(binding.is_active_in_conn(&conn, 1000));

        // Claiming by the assigned agent preserves the open-bound grant.
        let claimed = mutate(
            None,
            &mut conn,
            "dev",
            Actor::Agent("ag-alice"),
            serde_json::from_value(json!({
                "action": "claim",
                "work_id": wid,
                "expected_version": created["version"],
                "expected_generation": created["claim_generation"],
            }))
            .unwrap(),
            None,
        )
        .unwrap()["work"]
            .clone();
        assert!(binding.is_active_in_conn(&conn, 1000));

        // Completing immediately revokes the grant.
        let done = mutate(
            None,
            &mut conn,
            "dev",
            Actor::Agent("ag-alice"),
            serde_json::from_value(json!({
                "action": "complete",
                "work_id": wid,
                "expected_version": claimed["version"],
                "expected_generation": claimed["claim_generation"],
                "short_result": "done",
            }))
            .unwrap(),
            None,
        )
        .unwrap()["work"]
            .clone();
        assert!(!binding.is_active_in_conn(&conn, 1000));
        assert!(active_work_for_agent_in_conn(&conn, "ag-alice", 1000).is_empty());
        assert!(bind_work_for_agent_in_conn(&conn, wid, "ag-alice", 1000).is_err());

        // Reopening via Continue advances claim_generation and must NOT resurrect old grants.
        mutate(
            None,
            &mut conn,
            "dev",
            Actor::Operator,
            serde_json::from_value(json!({
                "action": "continue",
                "work_id": wid,
                "expected_version": done["version"],
                "expected_generation": done["claim_generation"],
                "reason": "Follow-up fix",
                "evidence_refs": ["ref:1"],
            }))
            .unwrap(),
            Some("continue-1"),
        )
        .unwrap();
        assert!(!binding.is_active_in_conn(&conn, 1000));
    }

    #[test]
    fn cancellation_release_reassignment_and_claim_expiry_revoke_immediately() {
        let (_root, mut conn) = setup_coord();

        // 1. Cancellation revokes immediately.
        let w_cancel = create_work(&mut conn, "Cancel me", None, Some("ag-alice"));
        let w_cancel_id = w_cancel["work_id"].as_str().unwrap();
        let claimed = mutate(
            None,
            &mut conn,
            "dev",
            Actor::Agent("ag-alice"),
            serde_json::from_value(json!({
                "action": "claim",
                "work_id": w_cancel_id,
                "expected_version": w_cancel["version"],
                "expected_generation": w_cancel["claim_generation"],
            }))
            .unwrap(),
            None,
        )
        .unwrap()["work"]
            .clone();
        let cancel_binding =
            bind_work_for_agent_in_conn(&conn, w_cancel_id, "ag-alice", 1000).unwrap();
        assert!(cancel_binding.was_claimed);
        assert!(cancel_binding.is_active_in_conn(&conn, 1000));

        mutate(
            None,
            &mut conn,
            "dev",
            Actor::Operator,
            serde_json::from_value(json!({
                "action": "cancel",
                "work_id": w_cancel_id,
                "expected_version": claimed["version"],
                "expected_generation": claimed["claim_generation"],
                "reason": "Superseded",
            }))
            .unwrap(),
            None,
        )
        .unwrap();
        assert!(!cancel_binding.is_active_in_conn(&conn, 1000));
        assert!(bind_work_for_agent_in_conn(&conn, w_cancel_id, "ag-alice", 1000).is_err());

        // 2. Reassignment to bob revokes alice's grant, and reassigning back to alice does NOT resurrect it.
        let w_reassign = create_work(&mut conn, "Reassign me", None, Some("ag-alice"));
        let w_reassign_id = w_reassign["work_id"].as_str().unwrap();
        let claimed = mutate(
            None,
            &mut conn,
            "dev",
            Actor::Agent("ag-alice"),
            serde_json::from_value(json!({
                "action": "claim",
                "work_id": w_reassign_id,
                "expected_version": w_reassign["version"],
                "expected_generation": w_reassign["claim_generation"],
            }))
            .unwrap(),
            None,
        )
        .unwrap()["work"]
            .clone();
        let alice_binding =
            bind_work_for_agent_in_conn(&conn, w_reassign_id, "ag-alice", 1000).unwrap();
        assert!(alice_binding.is_active_in_conn(&conn, 1000));

        let to_bob = mutate(
            None,
            &mut conn,
            "dev",
            Actor::Operator,
            serde_json::from_value(json!({
                "action": "reassign",
                "work_id": w_reassign_id,
                "expected_version": claimed["version"],
                "expected_generation": claimed["claim_generation"],
                "agent_id": "ag-bob",
            }))
            .unwrap(),
            None,
        )
        .unwrap()["work"]
            .clone();
        assert!(!alice_binding.is_active_in_conn(&conn, 1000));
        assert!(bind_work_for_agent_in_conn(&conn, w_reassign_id, "ag-alice", 1000).is_err());

        mutate(
            None,
            &mut conn,
            "dev",
            Actor::Operator,
            serde_json::from_value(json!({
                "action": "reassign",
                "work_id": w_reassign_id,
                "expected_version": to_bob["version"],
                "expected_generation": to_bob["claim_generation"],
                "agent_id": "ag-alice",
            }))
            .unwrap(),
            None,
        )
        .unwrap();
        assert!(
            !alice_binding.is_active_in_conn(&conn, 1000),
            "reassigning back to the original agent must not resurrect a prior claim_generation grant"
        );

        // 3. Release revokes both claimed-bound and open-then-claimed-then-released grants.
        let w_release = create_work(&mut conn, "Release me", None, Some("ag-alice"));
        let w_release_id = w_release["work_id"].as_str().unwrap();
        let open_binding =
            bind_work_for_agent_in_conn(&conn, w_release_id, "ag-alice", 1000).unwrap();
        let claimed = mutate(
            None,
            &mut conn,
            "dev",
            Actor::Agent("ag-alice"),
            serde_json::from_value(json!({
                "action": "claim",
                "work_id": w_release_id,
                "expected_version": w_release["version"],
                "expected_generation": w_release["claim_generation"],
            }))
            .unwrap(),
            None,
        )
        .unwrap()["work"]
            .clone();
        let claimed_binding =
            bind_work_for_agent_in_conn(&conn, w_release_id, "ag-alice", 1000).unwrap();
        assert!(open_binding.is_active_in_conn(&conn, 1000));
        assert!(claimed_binding.is_active_in_conn(&conn, 1000));

        mutate(
            None,
            &mut conn,
            "dev",
            Actor::Agent("ag-alice"),
            serde_json::from_value(json!({
                "action": "release",
                "work_id": w_release_id,
                "expected_version": claimed["version"],
                "expected_generation": claimed["claim_generation"],
            }))
            .unwrap(),
            None,
        )
        .unwrap();
        assert!(!claimed_binding.is_active_in_conn(&conn, 1000));
        assert!(!open_binding.is_active_in_conn(&conn, 1000));

        // 4. Claim expiry revokes at or after claim_expires_at.
        let w_exp = create_work(&mut conn, "Expiring claim", None, Some("ag-alice"));
        let w_exp_id = w_exp["work_id"].as_str().unwrap();
        mutate(
            None,
            &mut conn,
            "dev",
            Actor::Agent("ag-alice"),
            serde_json::from_value(json!({
                "action": "claim",
                "work_id": w_exp_id,
                "expected_version": w_exp["version"],
                "expected_generation": w_exp["claim_generation"],
            }))
            .unwrap(),
            None,
        )
        .unwrap();
        conn.execute(
            "UPDATE coord_work SET document_json = json_set(document_json, '$.claim_expires_at', 5000) WHERE work_id = ?1",
            params![w_exp_id],
        )
        .unwrap();
        let exp_binding = bind_work_for_agent_in_conn(&conn, w_exp_id, "ag-alice", 4999).unwrap();
        assert!(exp_binding.is_active_in_conn(&conn, 4999));
        assert!(!exp_binding.is_active_in_conn(&conn, 5000));
        assert!(!exp_binding.is_active_in_conn(&conn, 5001));
        assert!(bind_work_for_agent_in_conn(&conn, w_exp_id, "ag-alice", 5000).is_err());
        assert!(
            !active_work_for_agent_in_conn(&conn, "ag-alice", 5000)
                .iter()
                .any(|item| item.work_id == w_exp_id)
        );
    }
}
