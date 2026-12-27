//! Browser enrollment grants access to the Coord task surface only.
use super::*;

pub(crate) const COOKIE: &str = "__Secure-safeyolo-coord";
pub(crate) const INVITE_MINUTES: i64 = 10;
// Renew the persistent cookie when the paired browser opens the room list.
pub(crate) const COOKIE_MAX_AGE: i64 = 365 * 24 * 60 * 60;
// Keep the existing schema. Zero marks a pairing that lasts until revoked.
const UNTIL_REVOKED: i64 = 0;

fn browser_store(data: &Path) -> Result<Connection, Error> {
    let db = open(data)?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS browser_invites (
           hash TEXT PRIMARY KEY, expires INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS browser_sessions (
           id TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE,
           paired INTEGER NOT NULL, expires INTEGER NOT NULL
         );",
    )?;
    Ok(db)
}

pub(crate) fn invite(data: &Path) -> Result<Zeroizing<String>, Error> {
    let invite = secret()?;
    let db = browser_store(data)?;
    let issued = now();
    db.execute("DELETE FROM browser_invites WHERE expires <= ?1", [issued])?;
    db.execute(
        "INSERT INTO browser_invites VALUES (?1, ?2)",
        params![digest(&invite), issued + INVITE_MINUTES * 60],
    )?;
    Ok(invite)
}

pub(crate) fn exchange(data: &Path, invite: &str) -> Result<Option<Zeroizing<String>>, Error> {
    if !valid_secret(invite) {
        return Ok(None);
    }
    let mut db = browser_store(data)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let epoch = now();
    if tx.execute(
        "DELETE FROM browser_invites WHERE hash = ?1 AND expires > ?2",
        params![digest(invite), epoch],
    )? != 1
    {
        return Ok(None);
    }
    let session = secret()?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    tx.execute(
        "DELETE FROM browser_sessions WHERE expires <> 0 AND expires <= ?1",
        [epoch],
    )?;
    tx.execute(
        "INSERT INTO browser_sessions VALUES (?1, ?2, ?3, ?4)",
        params![id, digest(&session), epoch, UNTIL_REVOKED],
    )?;
    tx.commit()?;
    Ok(Some(session))
}

pub(crate) fn session_id(data: &Path, session: &str) -> Result<Option<String>, Error> {
    if !valid_secret(session) {
        return Ok(None);
    }
    let db = browser_store(data)?;
    let hash = digest(session);
    let epoch = now();
    let paired: Option<(String, i64)> = db.query_row(
        "SELECT id, expires FROM browser_sessions WHERE hash = ?1 AND (expires = 0 OR expires > ?2)",
        params![hash, epoch],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional()?;
    let Some((id, expires)) = paired else {
        return Ok(None);
    };
    if expires != UNTIL_REVOKED && db.execute(
        "UPDATE browser_sessions SET expires = 0 WHERE hash = ?1 AND (expires = 0 OR expires > ?2)",
        params![hash, epoch],
    )? != 1 {
        return Ok(None);
    }
    Ok(Some(id))
}

pub(crate) fn list(data: &Path) -> Result<Value, Error> {
    let db = browser_store(data)?;
    let mut statement = db.prepare(
        "SELECT id, paired, NULLIF(expires, 0) FROM browser_sessions
         WHERE expires = 0 OR expires > ?1 ORDER BY paired, id",
    )?;
    let sessions = statement
        .query_map([now()], |row| {
            Ok(
                json!({"id":row.get::<_, String>(0)?, "paired_at":row.get::<_, i64>(1)?,
            "expires_at":row.get::<_, Option<i64>>(2)?}),
            )
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({"sessions": sessions}))
}

pub(crate) fn revoke(data: &Path, id: &str) -> Result<bool, Error> {
    Ok(browser_store(data)?.execute("DELETE FROM browser_sessions WHERE id = ?1", [id])? == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_use_expiry_scope_and_revocation() {
        let data = tempfile::tempdir().unwrap();
        let data = data.path();
        let native_invite = super::super::invite(data).unwrap();
        assert!(exchange(data, &native_invite).unwrap().is_none());

        let expired = invite(data).unwrap();
        browser_store(data)
            .unwrap()
            .execute(
                "UPDATE browser_invites SET expires=0 WHERE hash=?1",
                [digest(&expired)],
            )
            .unwrap();
        assert!(exchange(data, &expired).unwrap().is_none());

        let before = now();
        let issued = invite(data).unwrap();
        let after = now();
        let expiry: i64 = browser_store(data)
            .unwrap()
            .query_row(
                "SELECT expires FROM browser_invites WHERE hash = ?1",
                [digest(&issued)],
                |row| row.get(0),
            )
            .unwrap();
        assert!((before + 600..=after + 600).contains(&expiry));
        let session = exchange(data, &issued).unwrap().unwrap();
        assert!(exchange(data, &issued).unwrap().is_none());
        assert!(session_id(data, &session).unwrap().is_some());
        assert!(!super::super::active(data, &session).unwrap());
        let listed = list(data).unwrap();
        assert!(listed["sessions"][0]["expires_at"].is_null());
        let id = listed["sessions"][0]["id"].as_str().unwrap();
        assert!(revoke(data, id).unwrap());
        assert!(session_id(data, &session).unwrap().is_none());
    }

    #[test]
    fn existing_browser_can_keep_pairing_but_expired_pairing_stays_expired() {
        let directory = tempfile::tempdir().unwrap();
        let data = directory.path();
        let active = exchange(data, &invite(data).unwrap()).unwrap().unwrap();
        let expired = exchange(data, &invite(data).unwrap()).unwrap().unwrap();
        let db = browser_store(data).unwrap();
        db.execute(
            "UPDATE browser_sessions SET expires = ?1 WHERE hash = ?2",
            params![now() + 60, digest(&active)],
        )
        .unwrap();
        db.execute(
            "UPDATE browser_sessions SET expires = ?1 WHERE hash = ?2",
            params![now() - 1, digest(&expired)],
        )
        .unwrap();
        assert!(session_id(data, &expired).unwrap().is_none());
        assert!(session_id(data, &active).unwrap().is_some());
        assert!(list(data).unwrap()["sessions"][0]["expires_at"].is_null());
    }
}
